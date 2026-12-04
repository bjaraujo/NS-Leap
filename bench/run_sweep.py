"""PractRand reduced-round sweep: NS-Leap against ChaCha.

For each cipher and round count, pipe the keystream from ksgen into PractRand's
RNG_test and record the first length at which PractRand reports FAIL (or
"pass" if it reaches the cap). Full logs go to bench/results/.

    python bench/run_sweep.py --cap 1GB
    python bench/run_sweep.py --cap 64GB --nsleap 2 3 24 --chacha 3 4 20

Needs bench/ksgen and bench/PractRand/RNG_test (with .exe on Windows); see bench/README.md.
"""
import argparse
import os
import re
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = ".exe" if os.name == "nt" else ""
KSGEN = os.path.join(HERE, "ksgen" + EXE)
RNG_TEST = os.path.join(HERE, "PractRand", "RNG_test" + EXE)
RESULTS = os.path.join(HERE, "results")

LEN_RE = re.compile(r"length=\s*([\d.]+\s*\w+)\s*\(2\^(\d+)")


def run_one(cipher, rounds, cap, seed):
    log_path = os.path.join(RESULTS, f"{cipher}_r{rounds}_cap{cap}_seed{seed}.txt")
    gen = subprocess.Popen([KSGEN, cipher, str(rounds), str(seed)], stdout=subprocess.PIPE)
    t0 = time.time()
    test = subprocess.run([RNG_TEST, "stdin32", "-tlmin", "1KB", "-tlmax", cap, "-multithreaded"],
                          stdin=gen.stdout, capture_output=True, text=True)
    gen.stdout.close()
    gen.kill()
    gen.wait()
    out = test.stdout + test.stderr
    with open(log_path, "w", encoding="utf-8") as f:
        f.write(out)

    first_fail, last_len, worst = None, None, ""
    for block in re.split(r"(?=rng=)", out):
        m = LEN_RE.search(block)
        if not m:
            continue
        last_len = (m.group(1), int(m.group(2)))
        if "FAIL" in block and first_fail is None:
            first_fail = last_len
            fails = [ln.strip() for ln in block.splitlines() if "FAIL" in ln]
            worst = fails[0] if fails else ""
    return {"cipher": cipher, "rounds": rounds, "first_fail": first_fail,
            "tested_to": last_len, "worst": worst, "seconds": round(time.time() - t0, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cap", default="1GB")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--nsleap", type=int, nargs="*", default=[1, 2, 3, 4, 5, 6, 24])
    ap.add_argument("--chacha", type=int, nargs="*", default=[1, 2, 3, 4, 5, 6, 8, 20])
    a = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    rows = []
    for cipher, rlist in (("nsleap", a.nsleap), ("chacha", a.chacha)):
        for r in rlist:
            res = run_one(cipher, r, a.cap, a.seed)
            rows.append(res)
            verdict = (f"FAIL at {res['first_fail'][0]} (2^{res['first_fail'][1]} bytes)"
                       if res["first_fail"] else f"pass to {res['tested_to'][0] if res['tested_to'] else '?'}")
            print(f"{cipher:7s} {r:3d} rounds: {verdict}  [{res['seconds']} s]", flush=True)

    summary = os.path.join(RESULTS, f"summary_cap{a.cap}_seed{a.seed}.md")
    with open(summary, "w", encoding="utf-8") as f:
        f.write(f"# PractRand sweep, cap {a.cap}, seed {a.seed}\n\n")
        f.write("| Cipher | Rounds | Result | Worst failing test at first failure |\n|---|---|---|---|\n")
        for res in rows:
            verdict = (f"fails at {res['first_fail'][0]}" if res["first_fail"]
                       else f"passes to {res['tested_to'][0] if res['tested_to'] else '?'}")
            f.write(f"| {res['cipher']} | {res['rounds']} | {verdict} | {res['worst']} |\n")
    print(f"\nSummary: {summary}")


if __name__ == "__main__":
    main()
