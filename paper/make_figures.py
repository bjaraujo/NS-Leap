"""Measurements for paper/nsleap.tex (writes paper/figures/data.json). Run from the project root,
then run paper/plot_figures.py."""
import json
import random
import sys

sys.path.insert(0, ".")
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from nsleap import leapfrog as lf  # noqa: E402

M = 0xFFFFFFFF
plt.rcParams.update({"font.family": "serif", "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
COL = {1: "#8a8f99", 2: "#0b4f8a", 3: "#c1121f"}


def avalanche(version, rounds, n=200, seed=1):
    rng = random.Random(seed)
    tot = 0
    for _ in range(n):
        x = [rng.getrandbits(32) for _ in range(16)]
        y = x[:]
        y[rng.randrange(16)] ^= 1 << rng.randrange(32)
        a, b = lf.permute(x, rounds, version=version), lf.permute(y, rounds, version=version)
        tot += sum(bin(p ^ q).count("1") for p, q in zip(a, b))
    return tot / n


def deterministic_pairs(version, rounds, n=48, seed=1):
    rng = random.Random(seed)
    xs = [[rng.getrandbits(32) for _ in range(16)] for _ in range(n)]
    fx = [lf.permute(x, rounds, version=version) for x in xs]
    pairs = 0
    for w in range(16):
        for b in range(32):
            al, nv = [M] * 16, [M] * 16
            for x, a in zip(xs, fx):
                y = x[:]
                y[w] ^= 1 << b
                d = [p ^ q for p, q in zip(a, lf.permute(y, rounds, version=version))]
                al = [s & t for s, t in zip(al, d)]
                nv = [s & ~t & M for s, t in zip(nv, d)]
            pairs += sum(bin(v).count("1") for v in al + nv)
    return pairs


data = {"avalanche": {}, "det": {}}
for v in (1, 2, 3):
    data["avalanche"][v] = [avalanche(v, r) for r in range(0, 9)]
    data["det"][v] = [deterministic_pairs(v, r) for r in range(1, 6)]
    print(v, [round(a) for a in data["avalanche"][v]], data["det"][v], flush=True)
json.dump(data, open("paper/figures/data.json", "w"), indent=1)
# The paper plots only the final design: run paper/plot_figures.py next.
