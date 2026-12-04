# Cryptanalysis challenge: break NS-Leap

I designed an experimental authenticated cipher called NS-Leap. Its core is a new 512-bit permutation, Leapfrog-512, modeled on a leapfrog (velocity-Verlet) fluid integrator. I want to know if it can be broken. The full algorithm is public (Kerckhoffs's principle); only the 256-bit key is secret.

## Your goals, in order of difficulty

1. **Recover the secret message** (ciphertext C1 below).
2. **Recover the key**, or any equivalent key that decrypts C1.
3. **Forge**: produce any (nonce, label, ciphertext+tag) not listed here that decrypts without an authentication error under the same key.
4. **Distinguish**: show that Leapfrog-512 (16 rounds), or NS-Leap's keystream, can be told apart from random with fewer than 2^128 work. Reduced-round results are welcome too: say how many rounds your attack breaks.

Please show your reasoning and any code you run. If you think it can't be broken with the information given, explain why, and name the strongest attack you'd try with more data.

## What you have

- The complete reference implementation (below). It is self-contained Python 3, standard library only, and includes a test vector that uses a public key so you can check your own implementation.
- Two messages sealed with the **same secret key** and different nonces. Both use the label (associated data) `to: Bob`.

**C1: the secret message** (37 bytes of plaintext + 16-byte tag)

```
nonce1 = ec6d39fc265ed0d41276cff2c1cf5bb4
label  = to: Bob   (ASCII, 7 bytes)
sealed1 = 5bbf391e74d4f0a00c860f5b5d64601731662320b87e85bd4b6059b14bc30500eee06abd1c47f0772bdbeb1c10bcb6ed01f4c31e3e
```

**C2: a known-plaintext pair** (same key, different nonce)

```
nonce2 = 8d740ad5644d9f58cbe747efcfb09ef6
label  = to: Bob
sealed2 = a466f61d40734326ed01a805fb4f42cf7162833313c5e048ad19baadf373c89a3c548a7de9816671e415f43b0a6c199809f730cdf9671a0df7e183b3d66d5715c43941291099649edd6bc4cd2bed1810f5e5dfc75506106b7207ebb8dbfc7dc7ca0220762a1ce625a9130a530c7821ffdb26b0166bd5cbe745b547a85d131e1df04224189e1888ecf9c598f73b30f2ca3ce3136223
plaintext2 = Known plaintext for the NS-Leap challenge. This sentence was sealed with the same key as the secret message, under a different nonce.
```

`plaintext2` is exactly the 133 ASCII bytes shown, with no trailing newline. `sealed` is the ciphertext followed by the 16-byte tag. All hex is lowercase. Decryption is `decrypt(key, nonce, bytes.fromhex(sealed), b"to: Bob")`.

## Design summary

- **State:** 8 cells around a loop. Each cell holds a pressure word P[i] and a velocity word V[i], 32 bits each, for 512 bits in total.
- **Round** (16 rounds in all):
  - **kick:** V[i] += f_i(P)
  - **drift:** P[i] ^= g_i(V)
  - **kick:** again, from the new P
  - **advect:** P rotates 1 cell and V rotates 3 cells
  - **force:** P[0] ^= a round constant
- **f and g:** each mixes near and far cells using modular addition, rotations, XOR and AND. Every half-step changes only one half of the state, using only the other half, so each step is exactly invertible.
- **Keystream:** ChaCha-style. Block j = x + permute(x), where x = key ‖ nonce ‖ j ‖ "NS-Leap!". Data blocks use counters 1, 2, … and block 0 keys the MAC.
- **MAC:** a keyed sponge. The MAC key is in P, and the data (padded label, padded ciphertext, then the lengths) is XORed into V 32 bytes at a time, with a permutation call after each block.
- **Known weaknesses found by the designer:** with modular additions replaced by XOR and the ANDs removed, the cipher is linear and the key falls to Gaussian elimination. With equal rotation amounts in every cell, the linear version repeats after 16 rounds. An earlier version had a probability-1 trail: flipping the top bit of every velocity word passed through unchanged, which allowed a MAC forgery. The current round has had all of these fixed. The designer's own differential and cube tests reach 2 rounds of 16.

## Reference implementation

```python
"""NS-Leap reference implementation (Leapfrog-512 version 3, 16 rounds).

Self-contained and standard library only. Matches nsleap/leapfrog.py
(version=3, rounds=16) byte for byte.
"""

import hmac
import struct

M = 0xFFFFFFFF
CELLS, ROUNDS = 8, 16
RC = [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
      0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
      0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
      0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA]
ROT_A = [9, 13, 17, 21, 25, 3, 5, 11]
ROT_B = [7, 19, 23, 29, 1, 15, 27, 10]
ROT_D = [13, 6, 18, 26, 2, 20, 30, 12]
ROT_E = [22, 11, 4, 16, 28, 8, 24, 19]
ROT_F = [3, 27, 14, 9, 31, 18, 6, 21]


def rotl(x, r):
    return ((x << r) | (x >> (32 - r))) & M


def kick_f(P, i):
    """Amount added to velocity V[i]; reads only the pressures P."""
    n = CELLS
    s = (P[i] + rotl(P[(i + 1) % n], ROT_A[i])) & M
    f = rotl(s, ROT_B[i]) ^ P[(i + 3) % n]
    f = (f + rotl(P[(i + 5) % n], ROT_E[i])) & M
    f ^= P[(i + 2) % n] & ~P[(i + 6) % n] & M
    return (f + rotl(P[(i + 4) % n] & P[(i + 7) % n], ROT_F[i])) & M


def drift_g(V, i):
    """Amount XORed into pressure P[i]; reads only the velocities V."""
    n = CELLS
    g = rotl((V[i - 1] + V[i]) & M, ROT_D[i])
    g = (g + V[(i + 4) % n]) & M
    g ^= V[(i + 2) % n] & ~V[(i + 6) % n] & M
    return (g + rotl(V[(i + 3) % n] & V[(i + 5) % n], ROT_F[i])) & M


def permute(state, rounds=ROUNDS):
    """Leapfrog-512: 16 words, state[:8] = pressures P, state[8:] = velocities V."""
    P, V = list(state[:CELLS]), list(state[CELLS:])
    for r in range(rounds):
        f = [kick_f(P, i) for i in range(CELLS)]                 # kick
        V = [(v + x) & M for v, x in zip(V, f)]
        g = [drift_g(V, i) for i in range(CELLS)]                # drift
        P = [p ^ x for p, x in zip(P, g)]
        f = [kick_f(P, i) for i in range(CELLS)]                 # kick again
        V = [(v + x) & M for v, x in zip(V, f)]
        P = P[-1:] + P[:-1]                                      # advect: P one cell
        V = V[-3:] + V[:-3]                                      #         V three cells
        P[0] ^= RC[r % len(RC)]                                  # force
    return P + V


def unpermute(state, rounds=ROUNDS):
    """Exact inverse of permute."""
    P, V = list(state[:CELLS]), list(state[CELLS:])
    for r in reversed(range(rounds)):
        P[0] ^= RC[r % len(RC)]
        P, V = P[1:] + P[:1], V[3:] + V[:3]
        V = [(v - x) & M for v, x in zip(V, [kick_f(P, i) for i in range(CELLS)])]
        P = [p ^ x for p, x in zip(P, [drift_g(V, i) for i in range(CELLS)])]
        V = [(v - x) & M for v, x in zip(V, [kick_f(P, i) for i in range(CELLS)])]
    return P + V


# ---------------------------------------------------------------------------
# NS-Leap AEAD: 32-byte key, 16-byte nonce, 16-byte tag. Words are little-endian.
# ---------------------------------------------------------------------------

CONST = list(struct.unpack("<2I", b"NS-Leap!"))


def _w(b):
    return list(struct.unpack(f"<{len(b) // 4}I", b))


def _b(w):
    return struct.pack(f"<{len(w)}I", *w)


def keystream_block(key, nonce, counter):
    """64 bytes: x = key | nonce | counter (2 words) | CONST; output x + permute(x) wordwise."""
    x = _w(key) + _w(nonce) + [counter & M, counter >> 32] + CONST
    return _b([(a + b) & M for a, b in zip(x, permute(x))])


def _xor_stream(key, nonce, data):
    out = bytearray()
    for j in range(0, len(data), 64):                 # data blocks use counters 1, 2, ...
        ks = keystream_block(key, nonce, 1 + j // 64)
        out += bytes(a ^ b for a, b in zip(data[j:j + 64], ks))
    return bytes(out)


def _mac(mac_key, ad, ct):
    """Keyed sponge: mac_key in P (capacity), data XORed into V 32 bytes at a time."""
    pad = lambda b: b + bytes(-len(b) % 32)
    data = pad(ad) + pad(ct) + struct.pack("<QQ", len(ad), len(ct)) + bytes(16)
    s = _w(mac_key) + [0] * 8
    for j in range(0, len(data), 32):
        s = s[:8] + [v ^ w for v, w in zip(s[8:], _w(data[j:j + 32]))]
        s = permute(s)
    return _b(s[8:])[:16]


def encrypt(key, nonce, plaintext, ad=b""):
    mac_key = keystream_block(key, nonce, 0)[:32]     # counter 0 keys the MAC
    ct = _xor_stream(key, nonce, plaintext)
    return ct + _mac(mac_key, ad, ct)


def decrypt(key, nonce, sealed, ad=b""):
    ct, tag = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(tag, _mac(keystream_block(key, nonce, 0)[:32], ad, ct)):
        raise ValueError("authentication failed")
    return _xor_stream(key, nonce, ct)


if __name__ == "__main__":
    k, n = bytes(range(32)), bytes(range(16))
    got = encrypt(k, n, b"hello NS-Leap", b"v1").hex()
    assert got == "cc15d7059816edfbda18741d9eb859180a069c6b152a1a96206e55780e", got
    print("test vector OK")
```
