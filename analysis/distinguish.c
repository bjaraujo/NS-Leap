/* Cube and rotational distinguishers on reduced-round Leapfrog-512 and the
 * NS-Leap keystream. Driven by analysis/run_distinguishers.py.
 *
 *   distinguish cube MODEL ROUNDS TRIALS SEED BIT...
 *       MODEL ks:   output x + pi(x); random key in P, V6,V7 = "NS-Leap!"
 *       MODEL perm: output pi(x); random secret in P
 *       BIT is a cube variable, 32 * word + bit, words 0..7 = P, 8..15 = V.
 *       Every other free bit is drawn afresh in each trial. Prints the number
 *       of output bits whose cube sum was 0 in every trial, the number that
 *       was 1 in every trial, then the 512 per-bit counts of ones.
 *
 *   distinguish rx ROUNDS ROT LOG2N CONSTANTS SEED
 *       Rotational pairs x, rot(x) (all 16 words rotated by ROT). For each
 *       output bit, counts how often pi(rot x) and rot(pi(x)) differ.
 *       CONSTANTS 0 removes the round constants. Prints the 512 counts.
 *
 *   distinguish words ROT LOG2N SEED
 *       How often the first k words of one kick, and of one drift, keep a
 *       rotational pair, k = 1..4.
 *
 *   distinguish test    checks the local round function against bench/ksgen.c
 */
#define main ksgen_main
#include "../bench/ksgen.c"
#undef main

static void permute_ex(u32 s[16], int rounds, int constants) {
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
        for (int i = 0; i < 8; i++) t[(i + 1) & 7] = P[i];
        memcpy(P, t, 32);
        for (int i = 0; i < 8; i++) t[(i + 3) & 7] = V[i];
        memcpy(V, t, 32);
        if (constants) P[0] ^= RC[r % 24];
    }
    memcpy(s, P, 32);
    memcpy(s + 8, V, 32);
}

static void random_state(u64 *z, u32 x[16]) {
    for (int i = 0; i < 16; i += 2) {
        u64 v = splitmix(z);
        x[i] = (u32)v;
        x[i + 1] = (u32)(v >> 32);
    }
}

static int cube(int argc, char **argv) {
    if (argc < 7) return 2;
    int ks = strcmp(argv[2], "ks") == 0;
    int rounds = atoi(argv[3]), trials = atoi(argv[4]);
    u64 z = strtoull(argv[5], 0, 0);
    int d = argc - 6, bit[64];
    if (d > 32) return 2;
    for (int i = 0; i < d; i++) bit[i] = atoi(argv[6 + i]);

    static int ones[512];
    for (int t = 0; t < trials; t++) {
        u32 x[16], y[16], acc[16] = {0};
        random_state(&z, x);
        if (ks) { x[14] = 0x4c2d534e; x[15] = 0x21706165; }
        for (int i = 0; i < d; i++) x[bit[i] >> 5] &= ~(1u << (bit[i] & 31));
        for (u64 v = 0; v < (1ull << d); v++) {
            if (v) {                      /* Gray code: toggle one cube bit */
                int j = __builtin_ctzll(v);
                x[bit[j] >> 5] ^= 1u << (bit[j] & 31);
            }
            memcpy(y, x, 64);
            permute_ex(y, rounds, 1);
            if (ks)
                for (int i = 0; i < 16; i++) acc[i] ^= x[i] + y[i];
            else
                for (int i = 0; i < 16; i++) acc[i] ^= y[i];
        }
        for (int k = 0; k < 512; k++) ones[k] += (acc[k >> 5] >> (k & 31)) & 1;
    }
    int zero = 0, one = 0;
    for (int k = 0; k < 512; k++) { zero += ones[k] == 0; one += ones[k] == trials; }
    printf("%d %d", zero, one);
    for (int k = 0; k < 512; k++) printf(" %d", ones[k]);
    printf("\n");
    return 0;
}

static int rx(int argc, char **argv) {
    if (argc < 7) return 2;
    int rounds = atoi(argv[2]), rot = atoi(argv[3]), log2n = atoi(argv[4]), constants = atoi(argv[5]);
    u64 z = strtoull(argv[6], 0, 0);
    static u64 cnt[512];
    for (u64 n = 0; n < (1ull << log2n); n++) {
        u32 x[16], y[16];
        random_state(&z, x);
        for (int i = 0; i < 16; i++) y[i] = rotl(x[i], rot);
        permute_ex(x, rounds, constants);
        permute_ex(y, rounds, constants);
        for (int i = 0; i < 16; i++) {
            u32 d = y[i] ^ rotl(x[i], rot);
            for (int j = 0; j < 32; j++) cnt[32 * i + j] += (d >> j) & 1;
        }
    }
    for (int k = 0; k < 512; k++) printf("%llu ", (unsigned long long)cnt[k]);
    printf("\n");
    return 0;
}

static int words(int argc, char **argv) {
    if (argc < 5) return 2;
    int rot = atoi(argv[2]), log2n = atoi(argv[3]);
    u64 z = strtoull(argv[4], 0, 0);
    u64 kick[4] = {0}, drift[4] = {0};
    for (u64 n = 0; n < (1ull << log2n); n++) {
        u32 x[16], y[16];
        random_state(&z, x);
        for (int i = 0; i < 16; i++) y[i] = rotl(x[i], rot);
        for (int k = 0; k < 4; k++) {          /* V_i + f_i(P) */
            if (y[8 + k] + kick_f(y, k) != rotl(x[8 + k] + kick_f(x, k), rot)) break;
            kick[k]++;
        }
        for (int k = 0; k < 4; k++) {          /* P_i ^ g_i(V) */
            if ((y[k] ^ drift_g(y + 8, k)) != rotl(x[k] ^ drift_g(x + 8, k), rot)) break;
            drift[k]++;
        }
    }
    for (int k = 0; k < 4; k++) printf("%llu ", (unsigned long long)kick[k]);
    for (int k = 0; k < 4; k++) printf("%llu ", (unsigned long long)drift[k]);
    printf("\n");
    return 0;
}

static int check(void) {
    u64 z = 1;
    for (int t = 0; t < 1000; t++) {
        u32 a[16], b[16];
        random_state(&z, a);
        memcpy(b, a, 64);
        leapfrog(a, 1 + t % 24);
        permute_ex(b, 1 + t % 24, 1);
        if (memcmp(a, b, 64)) { printf("MISMATCH\n"); return 1; }
    }
    u32 s[16];
    for (int i = 0; i < 16; i++) s[i] = i;
    permute_ex(s, 24, 1);
    put_words(s, 16);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "cube")) return cube(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "rx")) return rx(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "words")) return words(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "test")) return check();
    fprintf(stderr, "usage: distinguish cube|rx|words|test ... (see the source)\n");
    return 2;
}
