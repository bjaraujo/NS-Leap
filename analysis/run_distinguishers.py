"""Cube and rotational distinguishers on reduced-round Leapfrog-512.

Build the C program first (any C compiler):

    clang -O3 -march=native -o analysis/distinguish.exe analysis/distinguish.c   # Windows
    cc -O3 -march=native -o analysis/distinguish analysis/distinguish.c          # Linux / macOS

then, from the repository root:

    python analysis/run_distinguishers.py cubes
    python analysis/run_distinguishers.py rotational

Results go to analysis/results/. Everything is seeded, so a rerun repeats them.
"""

import argparse
import math
import os
import random
import subprocess
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, "distinguish.exe" if os.name == "nt" else "distinguish")
RESULTS = os.path.join(HERE, "results")
ALPHA = 0.001          # family-wise false-positive rate of each whole table


def run(*args):
    out = subprocess.run([EXE] + [str(a) for a in args], capture_output=True, text=True, check=True)
    return [int(v) for v in out.stdout.split()]


# ---------------------------------------------------------------------------
# Cubes
# ---------------------------------------------------------------------------
# Variables are placed only where the attacker has them: V0..V5 (nonce and
# counter) for the keystream, all of V for the permutation with a secret P.

MODELS = {"ks": [8, 9, 10, 11, 12, 13], "perm": [8, 9, 10, 11, 12, 13, 14, 15]}
SINGLE = {"ks": [8, 11, 12, 13], "perm": [8, 11, 13, 15]}


def cubes(model, d):
    words = MODELS[model]
    out = {}
    for w in SINGLE[model]:
        out[f"V{w - 8} low"] = [32 * w + b for b in range(d)]
    for w in (words[0], words[-1]):
        out[f"V{w - 8} high"] = [32 * w + 31 - b for b in range(d)]
    out["spread low"] = [32 * words[i % len(words)] + i // len(words) for i in range(d)]
    out["spread high"] = [32 * words[i % len(words)] + 31 - i // len(words) for i in range(d)]
    rng = random.Random(1000 + d)
    for k in range(4):
        out[f"random {k + 1}"] = sorted(rng.sample([32 * w + b for w in words for b in range(32)], d))
    return out


def binom_two_sided(c, n):
    """P(|X - n/2| >= |c - n/2|) for X ~ Binomial(n, 1/2)."""
    k = min(c, n - c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def chi_z(ones, trials):
    """Pooled test over all 512 output bits, as a standard normal score."""
    s = sum((c - trials / 2) ** 2 / (trials / 4) for c in ones)
    return (s - 512) / math.sqrt(1024 * (1 - 1 / trials))


def run_cubes(jobs):
    configs = []
    for model in MODELS:
        for rounds in (1, 2, 3, 4):
            for d, trials in ((8, 256), (12, 256), (16, 256), (20, 64), (24, 64)):
                for k, (name, bits) in enumerate(cubes(model, d).items()):
                    seed = 1 + 100000 * rounds + 100 * d + k + (50 if model == "perm" else 0)
                    configs.append((model, rounds, d, trials, name, seed, bits))
    n_bit_tests = 512 * len(configs)

    def one(cfg):
        model, rounds, d, trials, name, seed, bits = cfg
        r = run("cube", model, rounds, trials, seed, *bits)
        zero, one_, ones = r[0], r[1], r[2:]
        worst = min(binom_two_sided(c, trials) for c in ones)
        return cfg, zero + one_, chi_z(ones, trials), worst

    with ThreadPoolExecutor(jobs) as pool:
        rows = list(pool.map(one, configs))

    # thresholds: Bonferroni over every bit test, and over every pooled test
    p_bit = ALPHA / n_bit_tests
    z_pool = 5.0
    lines = [f"# {len(configs)} cube configurations; a bit is significant if p < {p_bit:.1e},",
             f"# a pooled score if z > {z_pool}.",
             "# model rounds dim trials cube constant_bits pooled_z smallest_bit_p hit"]
    reach = {}
    for (model, rounds, d, trials, name, seed, bits), const, z, worst in rows:
        hit = worst < p_bit or z > z_pool
        lines.append(f"{model} {rounds} {d} {trials} {name!r} {const} {z:.2f} {worst:.1e} {'HIT' if hit else '-'}")
        got = reach.setdefault((model, rounds, d), [0, 0, 0, -99.0, 1.0])
        got[0] += 1
        got[1] += hit
        got[2] = max(got[2], const)
        got[3] = max(got[3], z)
        got[4] = min(got[4], worst)
    summary = ["", "# summary: model rounds dim cubes cubes_hit max_constant_bits max_pooled_z smallest_bit_p"]
    for key in sorted(reach):
        n, h, c, z, p = reach[key]
        summary.append(f"# {key[0]} {key[1]} {key[2]} {n} {h} {c} {z:.2f} {p:.1e}")
    save("cubes.txt", lines + summary)


# ---------------------------------------------------------------------------
# Rotational pairs
# ---------------------------------------------------------------------------

def run_rotational(jobs, log2n=22):
    n = 1 << log2n
    sigma = 0.5 / math.sqrt(n)
    configs = [(constants, rounds, rot) for constants in (1, 0)
               for rounds in (1, 2, 3, 4) for rot in range(1, 32)]
    n_tests = 512 * len(configs)
    z_hit = 1.0
    while math.erfc(z_hit / math.sqrt(2)) > ALPHA / n_tests:
        z_hit += 0.01

    def one(cfg):
        constants, rounds, rot = cfg
        seed = 1 + 10000 * constants + 100 * rounds + rot
        cnt = run("rx", rounds, rot, log2n, constants, seed)
        k = max(range(512), key=lambda i: abs(cnt[i] - n / 2))
        return cfg, abs(cnt[k] / n - 0.5), k

    with ThreadPoolExecutor(jobs) as pool:
        rows = list(pool.map(one, configs))
    lines = [f"# 2^{log2n} rotational pairs per line; a bias is significant above z = {z_hit:.2f}",
             f"# (bias {z_hit * sigma:.5f}).",
             "# constants rounds rotation max_bias z output_bit hit"]
    best = {}
    for (constants, rounds, rot), bias, k in rows:
        z = bias / sigma
        lines.append(f"{constants} {rounds} {rot} {bias:.5f} {z:.2f} {k} {'HIT' if z > z_hit else '-'}")
        b = best.setdefault((constants, rounds), [0.0, 0, 0])
        if bias > b[0]:
            b[0], b[1] = bias, rot
        b[2] += z > z_hit
    lines += ["", "# summary: constants rounds max_bias z at_rotation rotations_hit"]
    for (constants, rounds), (bias, rot, h) in sorted(best.items()):
        lines.append(f"# {constants} {rounds} {bias:.5f} {bias / sigma:.2f} {rot} {h}")

    # how well does the per-addition rotational probability predict whole words?
    m = 26
    for rot in (1,):
        c = run("words", rot, m, 7)
        p1 = (1 + 2.0 ** (rot - 32) + 2.0 ** -rot + 2.0 ** -32) / 4
        lines += ["", f"# first k words of one half-step stay a rotational pair, rotation {rot}, 2^{m} pairs",
                  "# step k log2_measured log2_if_additions_were_independent"]
        for step, adds, got in (("kick", 4, c[:4]), ("drift", 3, c[4:])):
            for k, hits in enumerate(got, 1):
                meas = f"{math.log2(hits / 2 ** m):.2f}" if hits else "none"
                lines.append(f"# {step} {k} {meas} {k * adds * math.log2(p1):.2f}")
    save("rotational.txt", lines)


def save(name, lines):
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, name), "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(l for l in lines if l.startswith("#")))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("what", choices=["cubes", "rotational"])
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()
    (run_cubes if a.what == "cubes" else run_rotational)(a.jobs)


if __name__ == "__main__":
    main()
