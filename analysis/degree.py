"""Upper bounds on the algebraic degree of reduced-round Leapfrog-512.

Every bit of the computation graph of analysis/trails.py gets a bound on its
degree in the chosen variables: XOR takes the maximum, AND adds, and the
carries of an addition follow c' = x*y + c*(x + y). No monomial is ever
cancelled, so these are upper bounds only. A low bound would give a
distinguisher; a bound that reaches the number of variables certifies nothing.

    python -m analysis.degree
"""

import os

from analysis import trails

N = 32
ZERO = -1                      # the bit is identically zero (only the first carry)


def degrees(rounds, variable_words, keystream):
    """Degree bounds of the 512 output bits after `rounds` rounds."""
    g, outs = trails.build(rounds)
    n = N * len(variable_words)

    def mul(a, b):
        return ZERO if ZERO in (a, b) else min(n, a + b)

    def add(x, y):
        z, c = [], ZERO
        for i in range(N):
            z.append(max(x[i], y[i], c))
            c = max(mul(x[i], y[i]), mul(c, max(x[i], y[i])))
        return z

    nodes, word = [], 0
    ref = lambda a: [nodes[a[0]][(i - a[1]) % N] for i in range(N)]
    for kind, a, b in g.ops:
        if kind == "in":
            nodes.append([1 if word in variable_words else 0] * N)
            word += 1
        elif kind == "add":
            nodes.append(add(ref(a), ref(b)))
        elif kind == "xor":
            nodes.append([max(p, q) for p, q in zip(ref(a), ref(b))])
        else:
            nodes.append([mul(p, q) for p, q in zip(ref(a), ref(b))])
    out = [ref(o) for o in outs]
    if keystream:              # x + pi(x)
        out = [add(nodes[k], out[k]) for k in range(16)]
    return [d for w in out for d in w]


def main():
    lines = ["# upper bounds on algebraic degree over the 512 output bits",
             "# model variables rounds min median max bits_below_maximum"]
    for model, words, ks in (("ks", range(8, 14), True), ("perm", range(8, 16), False),
                             ("full", range(16), False)):
        n = N * len(words)
        for rounds in (1, 2, 3):
            d = sorted(degrees(rounds, set(words), ks))
            lines.append(f"{model} {n} {rounds} {d[0]} {d[256]} {d[-1]} {sum(x < n for x in d)}")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "degree.txt")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
