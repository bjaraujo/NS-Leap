"""Exact order of the linearised Leapfrog-512 round over GF(2).

With additions replaced by XOR and the AND terms removed, one round is an affine
map x -> Mx + c on GF(2)^512, and every round has the same M (only the round
constant changes). This builds M column by column and reports the smallest k
with M^k = I, by checking M^(2^j) for j = 0..9 and, if needed, the general case.

    python -m analysis.linear_order [--version 3]
"""
import argparse

from nsleap import leapfrog as lf

N = 512


def to_int(state):
    v = 0
    for w, word in enumerate(state):
        v |= word << (32 * w)
    return v


def to_state(v):
    return [(v >> (32 * w)) & 0xFFFFFFFF for w in range(16)]


def round_matrix(version):
    """Columns of M: image of each unit vector, minus the image of zero."""
    zero = to_int(lf.permute([0] * 16, 1, linear=True, version=version))
    return [to_int(lf.permute(to_state(1 << i), 1, linear=True, version=version)) ^ zero
            for i in range(N)]


def apply(cols, v):
    out, i = 0, 0
    while v:
        if v & 1:
            out ^= cols[i]
        v >>= 1
        i += 1
    return out


def mul(a, b):
    """Columns of A*B, both given as column lists."""
    return [apply(a, col) for col in b]


IDENTITY = [1 << i for i in range(N)]


def order(cols, limit=1 << 12):
    """Smallest k <= limit with M^k = I, or None."""
    p = cols
    for k in range(1, limit + 1):
        if p == IDENTITY:
            return k
        p = mul(cols, p)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", type=int, default=lf.VERSION)
    a = ap.parse_args()
    m = round_matrix(a.version)
    powers, p = {}, m
    for j in range(13):
        powers[1 << j] = p == IDENTITY
        p = mul(p, p)
    print("M^(2^j) == I for 2^j =", [k for k, ok in powers.items() if ok])
    first = min((k for k, ok in powers.items() if ok), default=None)
    if first is not None:
        print(f"order of M is {first} (it divides {first} and does not divide {first // 2})")
    else:
        print("order is not a power of two up to 4096; exact search:", order(m))


if __name__ == "__main__":
    main()
