"""Leapfrog-512 and NS-Leap: a research prototype, not for real data.

The idea: an incompressible flow preserves volume, so it is a bijection, and a
cipher's core is a keyed bijection. Physics already has a way to make the
discrete version exactly invertible: the leapfrog (Stormer-Verlet) integrator
written in integers, as in the bit-reversible integrators of Levesque and
Verlet (1993) and JANUS (2017). Each half-step updates one set of variables
using only the other set (a "shear"), so it can be undone by subtracting the
same amount. Cryptographers call that structure a Feistel network.

Leapfrog-512 is a 512-bit permutation built that way. The state is a loop of
8 cells, each with a pressure word P[i] and a velocity word V[i] (32 bits
each, a staggered grid). One round is:

    kick    V[i] += F_i(P)   near and far pressures push velocity
    drift   P[i] ^= G_i(V)   near and far velocities carry pressure
    kick    V[i] += F_i(P)   again, from the new pressures (velocity Verlet)
    advect  P moves 1 cell, V moves 3 cells  fixed transport around the loop
    force   P[0] ^= round constant            breaks symmetry between rounds

The modular additions and AND terms are the nonlinear term, playing the role
of u.grad(u) in Navier-Stokes. With linear=True they become XOR (and the ANDs
vanish), the map is linear over GF(2), and tests/test_leapfrog.py breaks it
with Gaussian elimination. Versions 1 and 2 are kept for the tests; version 1
is broken at every round count by a Galilean-invariance trail. See VERSION.

NS-Leap is an AEAD built from the permutation in standard ways: ChaCha-style
counter-mode keystream (permute, then add the input back) and a keyed sponge
MAC over the associated data and ciphertext (encrypt-then-MAC). The only new
component is the permutation; see docs/design.md for prior art and the
list of what is not claimed.

Educational code: unanalysed, not constant-time in Python, not for real data.
"""

import hmac
import struct

M = 0xFFFFFFFF
CELLS = 8
ROUNDS = 24          # v3: our attacks reach 2 rounds (12x margin); see docs/design.md
KEY_BYTES, NONCE_BYTES, TAG_BYTES, BLOCK = 32, 16, 16, 64
RATE = 32            # sponge absorbs into the 8 velocity words

# Round constants: first 32 bits of the fractional parts of cube roots of
# the first primes (the SHA-256 K values, reused as nothing-up-my-sleeve).
RC = [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
      0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
      0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
      0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA]


def rotl(x, r):
    return ((x << r) | (x >> (32 - r))) & M


# Rotation amounts differ per cell: a non-uniform medium. With the same amounts
# in every cell the linear skeleton commutes with the loop shift, lives in
# GF(2)[X]/(X^8 + 1) = GF(2)[X]/(X + 1)^8, and has tiny order: 16 rounds of the
# linear variant were exactly the identity (see docs/design.md).
ROT_A = [9, 13, 17, 21, 25, 3, 5, 11]
ROT_B = [7, 19, 23, 29, 1, 15, 27, 10]
ROT_D = [13, 6, 18, 26, 2, 20, 30, 12]
ROT_E = [22, 11, 4, 16, 28, 8, 24, 19]
ROT_F = [3, 27, 14, 9, 31, 18, 6, 21]

VERSION = 3
# Version 1 (kept for the tests that break it) had a probability-1 invariant
# at any number of rounds: flipping the top bit of all 8 velocity words just
# flips the same 8 bits of the output. Its drift saw only V[i-1] + V[i], and
# adding 2^31 to both cancels mod 2^32, so a uniform velocity shift left the
# pressure untouched: a discrete Galilean invariance. Version 2 couples each
# cell to distant cells (pressure in an incompressible flow is non-local) and
# adds AND terms, so every bit position is nonlinear, not only the carries.
#
# Version 3 is the full velocity-Verlet step: kick, drift, kick. Velocity is
# updated twice per round, from the pressures before and after the drift, and
# each half-step gains one more AND coupling. Two rounds of version 2 left
# 22,879 (input bit, output bit) pairs deterministic; version 3 leaves none.


def _add(a, b, linear):
    return (a ^ b) if linear else (a + b) & M


def _and(a, b, linear):
    return 0 if linear else a & ~b & M


def _kick_f(P, i, linear, version):
    """What cell i's velocity receives from the pressures (reads only P)."""
    n = CELLS
    s = _add(P[i], rotl(P[(i + 1) % n], ROT_A[i]), linear)
    if version == 1:
        return rotl(s, ROT_B[i]) ^ P[(i + 1) % n]
    f = rotl(s, ROT_B[i]) ^ P[(i + 3) % n]
    f = _add(f, rotl(P[(i + 5) % n], ROT_E[i]), linear)
    f ^= _and(P[(i + 2) % n], P[(i + 6) % n], linear)
    if version >= 3:
        f = _add(f, rotl(0 if linear else P[(i + 4) % n] & P[(i + 7) % n], ROT_F[i]), linear)
    return f


def _drift_g(V, i, linear, version):
    """What cell i's pressure receives from the velocities (reads only V)."""
    n = CELLS
    g = rotl(_add(V[i - 1], V[i], linear), ROT_D[i])
    if version == 1:
        return g
    g = _add(g, V[(i + 4) % n], linear)
    g ^= _and(V[(i + 2) % n], V[(i + 6) % n], linear)
    if version >= 3:
        g = _add(g, rotl(0 if linear else V[(i + 3) % n] & V[(i + 5) % n], ROT_F[i]), linear)
    return g


def permute(state, rounds=ROUNDS, linear=False, version=VERSION):
    """Leapfrog-512 on 16 words: state[:8] = pressure P, state[8:] = velocity V.

    linear=True replaces every addition by XOR and drops the AND terms.
    """
    P, V = list(state[:CELLS]), list(state[CELLS:])
    for r in range(rounds):
        f = [_kick_f(P, i, linear, version) for i in range(CELLS)]    # kick
        V = [_add(v, x, linear) for v, x in zip(V, f)]
        g = [_drift_g(V, i, linear, version) for i in range(CELLS)]   # drift
        P = [p ^ x for p, x in zip(P, g)]
        if version >= 3:                                              # second kick
            f = [_kick_f(P, i, linear, version) for i in range(CELLS)]
            V = [_add(v, x, linear) for v, x in zip(V, f)]
        P = P[-1:] + P[:-1]                                           # advect
        V = V[-3:] + V[:-3]
        P[0] ^= RC[r % len(RC)]                                       # force
    return P + V


def unpermute(state, rounds=ROUNDS, linear=False, version=VERSION):
    """Exact inverse: run the steps backwards (time reversal)."""
    P, V = list(state[:CELLS]), list(state[CELLS:])
    for r in reversed(range(rounds)):
        P[0] ^= RC[r % len(RC)]
        P = P[1:] + P[:1]
        V = V[3:] + V[:3]
        if version >= 3:
            f = [_kick_f(P, i, linear, version) for i in range(CELLS)]
            V = [(v ^ x) if linear else (v - x) & M for v, x in zip(V, f)]
        g = [_drift_g(V, i, linear, version) for i in range(CELLS)]
        P = [p ^ x for p, x in zip(P, g)]
        f = [_kick_f(P, i, linear, version) for i in range(CELLS)]
        V = [(v ^ x) if linear else (v - x) & M for v, x in zip(V, f)]
    return P + V


# ---------------------------------------------------------------------------
# NS-Leap AEAD
# ---------------------------------------------------------------------------

_CONST = struct.unpack("<2I", b"NS-Leap!")


def _words(b):
    return list(struct.unpack(f"<{len(b) // 4}I", b))


def _bytes(w):
    return struct.pack(f"<{len(w)}I", *w)


def keystream_block(key, nonce, counter, rounds=ROUNDS, linear=False, version=VERSION):
    """64 bytes: permute(key | nonce | counter | const), then add the input back."""
    x = _words(key) + _words(nonce) + [counter & M, counter >> 32] + list(_CONST)
    y = permute(x, rounds, linear, version)
    out = [(a ^ b) if linear else (a + b) & M for a, b in zip(x, y)]
    return _bytes(out)


def _xor_stream(key, nonce, data, rounds, version):
    out = bytearray()
    for j in range(0, len(data), BLOCK):
        ks = keystream_block(key, nonce, 1 + j // BLOCK, rounds, version=version)
        out += bytes(a ^ b for a, b in zip(data[j:j + BLOCK], ks))
    return bytes(out)


def _mac(mac_key, ad, ct, rounds, version):
    """Keyed sponge: the key sits in P (capacity), data is absorbed into V."""
    def padded(b):
        return b + bytes(-len(b) % RATE)
    data = padded(ad) + padded(ct) + struct.pack("<QQ", len(ad), len(ct)) + bytes(16)
    s = _words(mac_key) + [0] * CELLS
    for j in range(0, len(data), RATE):
        blk = _words(data[j:j + RATE])
        s = s[:CELLS] + [v ^ w for v, w in zip(s[CELLS:], blk)]
        s = permute(s, rounds, version=version)
    return _bytes(s[CELLS:])[:TAG_BYTES]


def _check(key, nonce):
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes and nonce {NONCE_BYTES} bytes")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, ad: bytes = b"", rounds=ROUNDS, version=VERSION) -> bytes:
    """Returns ciphertext || 16-byte tag. Never reuse a nonce with the same key."""
    _check(key, nonce)
    mac_key = keystream_block(key, nonce, 0, rounds, version=version)[:32]     # block 0 keys the MAC
    ct = _xor_stream(key, nonce, plaintext, rounds, version)
    return ct + _mac(mac_key, ad, ct, rounds, version)


def decrypt(key: bytes, nonce: bytes, sealed: bytes, ad: bytes = b"", rounds=ROUNDS, version=VERSION) -> bytes:
    """Returns the plaintext, or raises ValueError if anything was changed."""
    _check(key, nonce)
    if len(sealed) < TAG_BYTES:
        raise ValueError("ciphertext too short")
    ct, tag = sealed[:-TAG_BYTES], sealed[-TAG_BYTES:]
    mac_key = keystream_block(key, nonce, 0, rounds, version=version)[:32]
    if not hmac.compare_digest(tag, _mac(mac_key, ad, ct, rounds, version)):
        raise ValueError("authentication failed")
    return _xor_stream(key, nonce, ct, rounds, version)
