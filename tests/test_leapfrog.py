"""Leapfrog-512 permutation and NS-Leap AEAD, plus attacks on weakened versions.

Version 3 is the default. Versions 1 and 2 are kept so the attacks that
broke or limited them stay demonstrated.
"""

import hashlib
import random
import unittest

from nsleap import leapfrog as lf

M = 0xFFFFFFFF
GALILEAN = [0] * 8 + [1 << 31] * 8      # top bit of every velocity word


def rand_state(rng):
    return [rng.getrandbits(32) for _ in range(16)]


def max_bias(rounds, positions, n, rng, version=lf.VERSION):
    """Differential distinguisher: flip one input bit, record how often each
    of the 512 output bits flips. A random permutation gives ~0.5 everywhere."""
    worst = 0.0
    for w, bit in positions:
        cnt = [0] * 512
        for _ in range(n):
            x = rand_state(rng)
            y = x[:]
            y[w] ^= 1 << bit
            a, b = lf.permute(x, rounds, version=version), lf.permute(y, rounds, version=version)
            for k in range(16):
                d = a[k] ^ b[k]
                for j in range(32):
                    cnt[32 * k + j] += d >> j & 1
        worst = max(worst, max(abs(c / n - 0.5) for c in cnt))
    return worst


def has_deterministic_bit(rounds, positions, n, rng, version=lf.VERSION):
    """True if flipping some input bit always (or never) flips some output bit."""
    xs = [rand_state(rng) for _ in range(n)]
    fx = [lf.permute(x, rounds, version=version) for x in xs]
    for w, bit in positions:
        always, never = [M] * 16, [M] * 16
        for x, a in zip(xs, fx):
            y = x[:]
            y[w] ^= 1 << bit
            b = lf.permute(y, rounds, version=version)
            for k in range(16):
                d = a[k] ^ b[k]
                always[k] &= d
                never[k] &= ~d & M
        if any(always) or any(never):
            return True
    return False


def cube_constant_bits(rounds, cube, trials, rng, version=lf.VERSION):
    """Cube test: XOR the output over all 2^k settings of the cube bits, with
    the other bits random. Count output bits whose sum is the same every time.
    A random permutation gives ~0 for 16 trials."""
    same0, same1 = [M] * 16, [M] * 16
    for _ in range(trials):
        base = rand_state(rng)
        for w, b in cube:
            base[w] &= ~(1 << b) & M
        acc = [0] * 16
        for v in range(1 << len(cube)):
            x = base[:]
            for i, (w, b) in enumerate(cube):
                if v >> i & 1:
                    x[w] |= 1 << b
            acc = [a ^ c for a, c in zip(acc, lf.permute(x, rounds, version=version))]
        same0 = [s & ~a & M for s, a in zip(same0, acc)]
        same1 = [s & a for s, a in zip(same1, acc)]
    return sum(bin(s).count("1") for s in same0 + same1)


CUBES = {
    "P0 bits 0-7": [(0, b) for b in range(8)],
    "V0 bits 24-31": [(8, b) for b in range(24, 32)],
    "bit 0 of every P": [(w, 0) for w in range(8)],
    "bit 31 of every V": [(w, 31) for w in range(8, 16)],
}


def bits(b):
    return int.from_bytes(b, "little")


def linearization_attack(nonce, known, linear):
    """Treat key -> keystream as affine over GF(2) and solve for the key.

    `known` maps block counters to known keystream blocks (from known
    plaintext). Exact when the cipher really is linear; for the real cipher
    the model is wrong and the 'recovered' key is garbage. Returns (key, rank).
    """
    rows = []                       # (coefficients over the 256 key bits, rhs)
    for ctr, ks in known.items():
        zero = bits(lf.keystream_block(bytes(32), nonce, ctr, linear=linear))
        cols = [bits(lf.keystream_block((1 << i).to_bytes(32, "little"), nonce, ctr, linear=linear)) ^ zero
                for i in range(256)]
        target = bits(ks) ^ zero
        for j in range(512):
            rows.append([sum(1 << i for i in range(256) if cols[i] >> j & 1), target >> j & 1])
    pivots, r = [], 0
    for col in range(256):          # Gauss-Jordan over GF(2)
        p = next((k for k in range(r, len(rows)) if rows[k][0] >> col & 1), None)
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        for k in range(len(rows)):
            if k != r and rows[k][0] >> col & 1:
                rows[k][0] ^= rows[r][0]
                rows[k][1] ^= rows[r][1]
        pivots.append(col)
        r += 1
    key = sum(rows[k][1] << c for k, c in enumerate(pivots))
    return key.to_bytes(32, "little"), r


class TestPermutation(unittest.TestCase):
    def test_round_count(self):
        self.assertEqual(lf.ROUNDS, 24)  # 12x the 2 rounds our best attack reaches

    def test_inverse_is_exact(self):
        rng = random.Random(1)
        for version in (1, 2, 3):
            for linear in (False, True):
                for rounds in (1, 5, 16, 20, lf.ROUNDS, 32):
                    x = rand_state(rng)
                    y = lf.permute(x, rounds, linear, version)
                    self.assertEqual(lf.unpermute(y, rounds, linear, version), x)

    def test_regression(self):
        for version, digest in ((3, REG_PERM_V3), (2, REG_PERM_V2), (1, REG_PERM_V1)):
            out = lf.permute(list(range(16)), version=version)
            self.assertEqual(hashlib.sha256(lf._bytes(out)).hexdigest()[:16], digest)

    def test_linear_skeleton_has_no_short_period(self):
        """With equal rotations in every cell, 16 rounds of the linear variant were
        the identity. Per-cell rotations push the one-round order to 256 (v3)."""
        rng = random.Random(10)
        z = lf.permute([0] * 16, 1, linear=True)
        v = w = rand_state(rng)
        for k in range(1, 256):
            w = [a ^ b for a, b in zip(lf.permute(w, 1, linear=True), z)]
            self.assertNotEqual(w, v, k)

    def test_linear_variant_is_linear(self):
        rng = random.Random(2)
        z = lf.permute([0] * 16, linear=True)
        x, y = rand_state(rng), rand_state(rng)
        fx, fy = lf.permute(x, linear=True), lf.permute(y, linear=True)
        fxy = lf.permute([a ^ b for a, b in zip(x, y)], linear=True)
        self.assertEqual(fxy, [a ^ b ^ c for a, b, c in zip(fx, fy, z)])  # affine

    def test_avalanche_full_rounds(self):
        rng = random.Random(3)
        total = 0
        for _ in range(64):
            x = rand_state(rng)
            y = x[:]
            y[rng.randrange(16)] ^= 1 << rng.randrange(32)
            total += sum(bin(a ^ b).count("1") for a, b in zip(lf.permute(x), lf.permute(y)))
        self.assertAlmostEqual(total / (64 * 512), 0.5, delta=0.02)


class TestVersion1Breaks(unittest.TestCase):
    """The attacks that broke version 1, kept as regression tests."""

    def test_galilean_invariance_at_every_round_count(self):
        rng = random.Random(20)
        for rounds in (1, 16, 64):
            x = rand_state(rng)
            y = [a ^ d for a, d in zip(x, GALILEAN)]
            out = [a ^ b for a, b in zip(lf.permute(x, rounds, version=1), lf.permute(y, rounds, version=1))]
            self.assertEqual(out, GALILEAN)

    def test_cube_breaks_all_16_rounds(self):
        n = cube_constant_bits(16, CUBES["bit 31 of every V"], 4, random.Random(21), version=1)
        self.assertEqual(n, 512)

    def test_mac_forgery(self):
        """Flip the Galilean bits in two consecutive AD blocks: the differences
        cancel inside the sponge, so the old tag still verifies."""
        rng = random.Random(22)
        key, nonce, ad = rng.randbytes(32), rng.randbytes(16), rng.randbytes(64)
        flip = bytes(0x80 if i % 4 == 3 else 0 for i in range(32)) * 2
        forged_ad = bytes(a ^ f for a, f in zip(ad, flip))
        sealed = lf.encrypt(key, nonce, b"pay 100 to Bob", ad, version=1)
        self.assertEqual(lf.decrypt(key, nonce, sealed, forged_ad, version=1), b"pay 100 to Bob")
        sealed = lf.encrypt(key, nonce, b"pay 100 to Bob", ad)
        with self.assertRaises(ValueError):
            lf.decrypt(key, nonce, sealed, forged_ad)

    def test_four_rounds_have_deterministic_bits(self):
        self.assertTrue(has_deterministic_bit(4, [(8, 31)], 48, random.Random(23), version=1))


class TestSelfAttack(unittest.TestCase):
    """Version 2 against the same attacks."""

    def test_no_galilean_invariance(self):
        rng = random.Random(30)
        x = rand_state(rng)
        y = [a ^ d for a, d in zip(x, GALILEAN)]
        out = [a ^ b for a, b in zip(lf.permute(x), lf.permute(y))]
        self.assertNotEqual(out, GALILEAN)
        self.assertGreater(sum(bin(w).count("1") for w in out), 200)

    def test_no_uniform_top_or_bottom_bit_trails(self):
        """Patterns that cancel in sums (equal flips in many words) never pass
        2 rounds unchanged; the full search of all 2^16 such masks is in docs."""
        rng = random.Random(31)
        masks = [0xFF00, 0x00FF, 0xFFFF, 0x5555, 0xAAAA, 0x0F0F, 0xF0F0, 0x3333, 0xCCCC]
        for bit in (31, 0):
            for mask in masks:
                d = [(1 << bit) if mask >> w & 1 else 0 for w in range(16)]
                outs = set()
                for _ in range(4):
                    x = rand_state(rng)
                    y = [a ^ e for a, e in zip(x, d)]
                    outs.add(tuple(a ^ b for a, b in zip(lf.permute(x, 2), lf.permute(y, 2))))
                self.assertGreater(len(outs), 1, (bit, hex(mask)))

    def test_one_round_has_deterministic_bits(self):
        self.assertTrue(has_deterministic_bit(1, [(15, 31)], 48, random.Random(32)))

    def test_two_rounds_have_none(self):
        """Every one of the 512 single-bit flips, 48 samples each."""
        pos = [(w, b) for w in range(16) for b in range(32)]
        self.assertFalse(has_deterministic_bit(2, pos, 48, random.Random(33)))

    def test_version2_had_deterministic_bits_at_two_rounds(self):
        """What kick-drift-kick fixed: version 2 still had them after 2 rounds."""
        self.assertTrue(has_deterministic_bit(2, [(0, 3), (1, 9)], 48, random.Random(35), version=2))

    def test_two_rounds_still_biased(self):
        """Our best attack on version 3: a 2-round bias (about 0.15), not deterministic."""
        self.assertGreater(max_bias(2, [(15, 23)], 2048, random.Random(36)), 0.1)

    def test_three_rounds_resist_bias(self):
        self.assertLess(max_bias(3, [(15, 23), (6, 3), (8, 31)], 1024, random.Random(37)), 0.07)

    def test_cubes_fail_from_two_rounds(self):
        rng = random.Random(34)
        for name, cube in CUBES.items():
            self.assertEqual(cube_constant_bits(2, cube, 16, rng), 0, name)

    def test_full_rounds_resist_bias(self):
        pos = [(8, 31), (13, 31), (0, 0)]
        self.assertLess(max_bias(lf.ROUNDS, pos, 512, random.Random(6)), 0.1)

    def test_linear_variant_key_recovered(self):
        """Without the nonlinear terms, known keystream gives an equivalent key."""
        rng = random.Random(7)
        key, nonce = rng.randbytes(32), rng.randbytes(16)
        known = {c: lf.keystream_block(key, nonce, c, linear=True) for c in (1, 2, 3)}
        guess, rank = linearization_attack(nonce, known, linear=True)
        self.assertEqual(rank, LINEAR_RANK)
        for c in (4, 5, 1000):
            self.assertEqual(lf.keystream_block(guess, nonce, c, linear=True),
                             lf.keystream_block(key, nonce, c, linear=True))

    def test_real_cipher_resists_linearization(self):
        rng = random.Random(8)
        key, nonce = rng.randbytes(32), rng.randbytes(16)
        known = {c: lf.keystream_block(key, nonce, c) for c in (1, 2, 3)}
        guess, _ = linearization_attack(nonce, known, linear=False)
        self.assertNotEqual(guess, key)
        self.assertNotEqual(lf.keystream_block(guess, nonce, 1), lf.keystream_block(key, nonce, 1))


class TestAEAD(unittest.TestCase):
    def setUp(self):
        rng = random.Random(9)
        self.key, self.nonce = rng.randbytes(32), rng.randbytes(16)

    def test_round_trip(self):
        for n in (0, 1, 31, 32, 63, 64, 65, 200):
            m = bytes(range(256))[:n]
            for ad in (b"", b"header"):
                c = lf.encrypt(self.key, self.nonce, m, ad)
                self.assertEqual(len(c), n + lf.TAG_BYTES)
                self.assertEqual(lf.decrypt(self.key, self.nonce, c, ad), m)

    def test_tampering_rejected(self):
        c = lf.encrypt(self.key, self.nonce, b"hello NS-Leap", b"ad")
        for i in (0, 5, len(c) - 1):
            bad = bytearray(c)
            bad[i] ^= 1
            with self.assertRaises(ValueError):
                lf.decrypt(self.key, self.nonce, bytes(bad), b"ad")
        with self.assertRaises(ValueError):
            lf.decrypt(self.key, self.nonce, c, b"AD")
        with self.assertRaises(ValueError):
            lf.decrypt(self.key, bytes(16), c, b"ad")
        with self.assertRaises(ValueError):
            lf.decrypt(bytes(32), self.nonce, c, b"ad")
        with self.assertRaises(ValueError):
            lf.decrypt(self.key, self.nonce, c[:-1], b"ad")

    def test_padding_ambiguity_rejected(self):
        c1 = lf.encrypt(self.key, self.nonce, b"", b"ab")
        with self.assertRaises(ValueError):
            lf.decrypt(self.key, self.nonce, c1, b"ab\x00")

    def test_bad_sizes(self):
        with self.assertRaises(ValueError):
            lf.encrypt(bytes(16), self.nonce, b"x")
        with self.assertRaises(ValueError):
            lf.decrypt(self.key, self.nonce, b"short")

    def test_regression(self):
        c = lf.encrypt(bytes(range(32)), bytes(range(16)), b"hello NS-Leap", b"v1")
        self.assertEqual(hashlib.sha256(c).hexdigest()[:16], REG_AEAD)


REG_PERM_V3 = "747f701c09b7043b"
REG_PERM_V2 = "5d16b54cf5dd1a99"
REG_PERM_V1 = "08b4b3441a4047fc"
REG_AEAD = "c5eeebb33485522b"
LINEAR_RANK = 247  # key bits that reach the keystream when everything is XOR



class TestPaperVectors(unittest.TestCase):
    """The test vectors printed in the appendix of paper/nsleap.tex."""

    def test_vectors(self):
        out = " ".join(f"{w:08x}" for w in lf.permute(list(range(16))))
        self.assertEqual(out, "d9a20803 beab545b 9025e943 ea66da23 f8ce04f3 e1886ba7 c50bab3b 3effbbda "
                              "36071f44 921e525c 47e616a4 b766bbe5 b7ea2a74 04ebe512 42512b74 33066cc4")
        k, n = bytes(range(32)), bytes(range(16))
        self.assertEqual(lf.keystream_block(k, n, 1).hex(),
                         "47f21648e00b996f7cb7d9fe71466db7d0959465b008c6fc1136d4abe7ebea79"
                         "2f3b174b5e7c8d18b04d2005e44577793379ba1d8f572d96003fed34ebfbbf2f")
        self.assertEqual(lf.encrypt(k, n, b"hello NS-Leap", b"v1").hex(),
                         "2f977a248f2bd73c51fbbc9f01bea527faf7226e2c2b83749e13ba05e5")


if __name__ == "__main__":
    unittest.main()
