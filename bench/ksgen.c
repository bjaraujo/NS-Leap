/* Keystream generator for statistical testing (PractRand, TestU01).
 *
 *   ksgen nsleap ROUNDS [SEED] [BYTES]   NS-Leap keystream (Leapfrog-512, v3)
 *   ksgen chacha ROUNDS [SEED] [BYTES]   ChaCha keystream, reduced to ROUNDS
 *   ksgen test                           print values to check against the
 *                                        Python reference and RFC 8439
 *
 * Both ciphers run in their normal counter mode: a fixed key and nonce derived
 * from SEED, block counter 0, 1, 2, ..., and the input added back after the
 * permutation. Output goes to stdout as raw bytes, forever unless BYTES is
 * given. ChaCha uses the original 64-bit counter layout (words 12-13) so the
 * counter never wraps inside a 1 TB run.
 *
 * Mirrors nsleap/leapfrog.py. Not constant-time; for testing only.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

typedef uint32_t u32;
typedef uint64_t u64;

static inline u32 rotl(u32 x, int r) { r &= 31; return r ? (x << r) | (x >> (32 - r)) : x; }

/* ---------------- Leapfrog-512 (version 3) ---------------- */

static const u32 RC[24] = {
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA};
static const int RA[8] = {9, 13, 17, 21, 25, 3, 5, 11};
static const int RB[8] = {7, 19, 23, 29, 1, 15, 27, 10};
static const int RD[8] = {13, 6, 18, 26, 2, 20, 30, 12};
static const int RE[8] = {22, 11, 4, 16, 28, 8, 24, 19};
static const int RF[8] = {3, 27, 14, 9, 31, 18, 6, 21};

static inline u32 kick_f(const u32 *P, int i) {
    u32 s = P[i] + rotl(P[(i + 1) & 7], RA[i]);
    u32 f = rotl(s, RB[i]) ^ P[(i + 3) & 7];
    f += rotl(P[(i + 5) & 7], RE[i]);
    f ^= P[(i + 2) & 7] & ~P[(i + 6) & 7];
    f += rotl(P[(i + 4) & 7] & P[(i + 7) & 7], RF[i]);
    return f;
}

static inline u32 drift_g(const u32 *V, int i) {
    u32 g = rotl(V[(i + 7) & 7] + V[i], RD[i]);
    g += V[(i + 4) & 7];
    g ^= V[(i + 2) & 7] & ~V[(i + 6) & 7];
    g += rotl(V[(i + 3) & 7] & V[(i + 5) & 7], RF[i]);
    return g;
}

static void leapfrog(u32 s[16], int rounds) {
    u32 P[8], V[8], f[8], t[8];
    memcpy(P, s, 32);
    memcpy(V, s + 8, 32);
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < 8; i++) f[i] = kick_f(P, i);
        for (int i = 0; i < 8; i++) V[i] += f[i];
        for (int i = 0; i < 8; i++) f[i] = drift_g(V, i);
        for (int i = 0; i < 8; i++) P[i] ^= f[i];
        for (int i = 0; i < 8; i++) f[i] = kick_f(P, i);
        for (int i = 0; i < 8; i++) V[i] += f[i];
        for (int i = 0; i < 8; i++) t[(i + 1) & 7] = P[i];   /* advect P by 1 */
        memcpy(P, t, 32);
        for (int i = 0; i < 8; i++) t[(i + 3) & 7] = V[i];   /* advect V by 3 */
        memcpy(V, t, 32);
        P[0] ^= RC[r % 24];                                   /* force */
    }
    memcpy(s, P, 32);
    memcpy(s + 8, V, 32);
}

/* x = key(8) | nonce(4) | counter lo, hi | "NS-Leap!" ; out = x + permute(x) */
static void nsleap_block(const u32 key[8], const u32 nonce[4], u64 ctr, int rounds, u32 out[16]) {
    u32 x[16], y[16];
    memcpy(x, key, 32);
    memcpy(x + 8, nonce, 16);
    x[12] = (u32)ctr;
    x[13] = (u32)(ctr >> 32);
    x[14] = 0x4c2d534e; /* "NS-L" */
    x[15] = 0x21706165; /* "eap!" */
    memcpy(y, x, 64);
    leapfrog(y, rounds);
    for (int i = 0; i < 16; i++) out[i] = x[i] + y[i];
}

/* ---------------- ChaCha ---------------- */

#define QR(a, b, c, d)                    \
    a += b; d ^= a; d = rotl(d, 16);      \
    c += d; b ^= c; b = rotl(b, 12);      \
    a += b; d ^= a; d = rotl(d, 8);       \
    c += d; b ^= c; b = rotl(b, 7);

/* Round r is a column round when r is even and a diagonal round when odd, so
 * ROUNDS = 20 is ChaCha20 and ROUNDS = 8 is ChaCha8. Input word layout:
 * constants(4) | key(8) | counter lo, hi | nonce(2). */
static void chacha_block(const u32 key[8], const u32 *nonce, u64 ctr, int rounds, u32 out[16],
                         int ietf_counter32) {
    u32 x[16], s[16];
    x[0] = 0x61707865; x[1] = 0x3320646e; x[2] = 0x79622d32; x[3] = 0x6b206574;
    memcpy(x + 4, key, 32);
    if (ietf_counter32) {               /* RFC 8439 layout: 32-bit counter, 96-bit nonce */
        x[12] = (u32)ctr;
        x[13] = nonce[0]; x[14] = nonce[1]; x[15] = nonce[2];
    } else {
        x[12] = (u32)ctr; x[13] = (u32)(ctr >> 32);
        x[14] = nonce[0]; x[15] = nonce[1];
    }
    memcpy(s, x, 64);
    for (int r = 0; r < rounds; r++) {
        if ((r & 1) == 0) {
            QR(s[0], s[4], s[8], s[12]) QR(s[1], s[5], s[9], s[13])
            QR(s[2], s[6], s[10], s[14]) QR(s[3], s[7], s[11], s[15])
        } else {
            QR(s[0], s[5], s[10], s[15]) QR(s[1], s[6], s[11], s[12])
            QR(s[2], s[7], s[8], s[13]) QR(s[3], s[4], s[9], s[14])
        }
    }
    for (int i = 0; i < 16; i++) out[i] = x[i] + s[i];
}

/* ---------------- driver ---------------- */

static u64 splitmix(u64 *z) {
    u64 x = (*z += 0x9E3779B97F4A7C15ull);
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

static void put_words(const u32 *w, int n) {
    for (int i = 0; i < n; i++) printf("%08x%c", w[i], i + 1 == n ? '\n' : ' ');
}

static void put_bytes(const u32 *w, int n) {     /* little-endian byte order, as hex */
    for (int i = 0; i < n; i++)
        for (int b = 0; b < 4; b++) printf("%02x", (w[i] >> (8 * b)) & 0xff);
    printf("\n");
}

static int self_test(void) {
    u32 s[16], key[8], nonce[4], out[16];
    for (int i = 0; i < 16; i++) s[i] = i;
    leapfrog(s, 24);
    printf("leapfrog24(0..15): ");
    put_words(s, 16);

    const unsigned char *k = (const unsigned char *)"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
                                                    "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
    for (int i = 0; i < 8; i++) key[i] = k[4 * i] | k[4 * i + 1] << 8 | k[4 * i + 2] << 16 | (u32)k[4 * i + 3] << 24;
    for (int i = 0; i < 4; i++) nonce[i] = key[i];   /* nonce bytes 00..0f */
    nsleap_block(key, nonce, 1, 24, out);
    printf("nsleap block 1:    ");
    put_bytes(out, 16);

    /* RFC 8439 section 2.3.2: key 00..1f, nonce 00 00 00 09 00 00 00 4a 00 00 00 00, counter 1 */
    u32 n3[3] = {0x09000000, 0x4a000000, 0x00000000};
    chacha_block(key, n3, 1, 20, out, 1);
    printf("chacha20 rfc8439:  ");
    put_bytes(out, 16);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "test") == 0) return self_test();
    if (argc < 3) {
        fprintf(stderr, "usage: ksgen nsleap|chacha ROUNDS [SEED] [BYTES]\n       ksgen test\n");
        return 2;
    }
    int is_nsleap = strcmp(argv[1], "nsleap") == 0;
    if (!is_nsleap && strcmp(argv[1], "chacha") != 0) { fprintf(stderr, "unknown cipher\n"); return 2; }
    int rounds = atoi(argv[2]);
    u64 seed = argc > 3 ? strtoull(argv[3], 0, 0) : 1;
    u64 limit = argc > 4 ? strtoull(argv[4], 0, 0) : 0;

    u32 key[8], nonce[4];
    u64 z = seed;
    for (int i = 0; i < 8; i += 2) { u64 v = splitmix(&z); key[i] = (u32)v; key[i + 1] = (u32)(v >> 32); }
    for (int i = 0; i < 4; i += 2) { u64 v = splitmix(&z); nonce[i] = (u32)v; nonce[i + 1] = (u32)(v >> 32); }

#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    enum { BLOCKS = 4096 };
    static u32 buf[BLOCKS * 16];
    u64 ctr = 0, written = 0;
    for (;;) {
        for (int b = 0; b < BLOCKS; b++, ctr++) {
            if (is_nsleap) nsleap_block(key, nonce, ctr, rounds, buf + 16 * b);
            else chacha_block(key, nonce, ctr, rounds, buf + 16 * b, 0);
        }
        size_t n = sizeof buf;
        if (limit && written + n > limit) n = (size_t)(limit - written);
        if (fwrite(buf, 1, n, stdout) != n) return 0;   /* reader closed the pipe */
        written += n;
        if (limit && written >= limit) return 0;
    }
}
