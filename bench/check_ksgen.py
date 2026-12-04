"""Check ksgen's streamed output against nsleap/leapfrog.py (any round count)
and against the `cryptography` package's ChaCha20 (20 rounds), plus a pure
Python reduced-round ChaCha. Run from the project root:

    python bench/check_ksgen.py bench/ksgen        (bench/ksgen.exe on Windows)
"""
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from nsleap import leapfrog as lf  # noqa: E402

M64 = (1 << 64) - 1


def splitmix(z):
    z = (z + 0x9E3779B97F4A7C15) & M64
    x = z
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & M64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & M64
    return z, x ^ (x >> 31)


def key_nonce(seed):
    z, out = seed, []
    for _ in range(6):
        z, v = splitmix(z)
        out += [v & 0xFFFFFFFF, v >> 32]
    return struct.pack("<8I", *out[:8]), struct.pack("<4I", *out[8:])


def chacha_py(key, nonce8, ctr, rounds):
    rotl = lambda x, r: ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF
    x = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key),
         ctr & 0xFFFFFFFF, ctr >> 32, *struct.unpack("<2I", nonce8)]
    s = list(x)

    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)
    for r in range(rounds):
        if r % 2 == 0:
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        else:
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(x, s)])


def run(exe, cipher, rounds, seed, nbytes):
    return subprocess.run([exe, cipher, str(rounds), str(seed), str(nbytes)],
                          capture_output=True, check=True).stdout


def main(exe):
    blocks = 5
    for rounds in (1, 2, 3, 5, 24):
        for seed in (1, 99):
            key, nonce = key_nonce(seed)
            want = b"".join(lf.keystream_block(key, nonce, c, rounds) for c in range(blocks))
            assert run(exe, "nsleap", rounds, seed, 64 * blocks) == want, ("nsleap", rounds, seed)
    for rounds in (1, 2, 3, 4, 8, 20):
        for seed in (1, 99):
            key, nonce = key_nonce(seed)
            want = b"".join(chacha_py(key, nonce[:8], c, rounds) for c in range(blocks))
            assert run(exe, "chacha", rounds, seed, 64 * blocks) == want, ("chacha", rounds, seed)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        key, nonce = key_nonce(7)
        enc = Cipher(algorithms.ChaCha20(key, struct.pack("<Q", 0) + nonce[:8]), mode=None).encryptor()
        assert run(exe, "chacha", 20, 7, 64 * blocks) == enc.update(bytes(64 * blocks)), "cryptography"
        print("ChaCha20 matches the cryptography package")
    except ImportError:
        print("cryptography not installed; skipped")
    print("ksgen matches the references")


if __name__ == "__main__":
    main(os.path.abspath(sys.argv[1]))
