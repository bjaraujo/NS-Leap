"""Automated differential and linear trail search for Leapfrog-512 (version 3).

Leapfrog-512 is written as a graph of 32-bit word operations: modular
addition, XOR and AND, with rotations, NOT and round constants folded into
the edges. From that graph we build two CP-SAT models (Google OR-Tools):

* differential: XOR differences on every word. Addition uses the exact
  Lipmaa-Moriai rule (FSE 2001); an AND bit costs one bit of probability when
  either input bit differs.
* linear: masks on every word. Addition uses Wallen's rule (2003); an AND bit
  with output mask 1 costs one bit of correlation. A word used several times
  gets the XOR of the masks of its uses (the branching rule).

The solver minimises the trail weight, -log2 of the probability or of the
absolute correlation. It reports the best trail found and a proven lower
bound: no trail through that many rounds has a smaller weight.

By default the differential model also gives every value bit read by an AND
gate one shared variable, and fixes each AND output difference from those
values. Gates that read the same words then cannot make contradictory
assumptions. Without this (--independent), the search reports the Galilean
flip as a 1-round trail of weight 16, which is in fact impossible: its AND
conditions require four top bits in a cycle to each differ from the next.
Additions are still treated as independent (the Markov assumption), the
weight still counts one bit per active AND bit even when two gates impose the
same condition, and a differential (or linear hull) can be stronger than its
best trail. The bounds are therefore model bounds, not proofs about the cipher.

Usage (needs OR-Tools: pip install ortools):
    python -m analysis.trails diff 2 --time 600
    python -m analysis.trails lin 2 --time 600
"""

import argparse
import random
import time

from nsleap import leapfrog as lf

N = 32
M = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# The round function as a graph
# ---------------------------------------------------------------------------
# A reference to a word is (node, rot, mask): the word rotl(value[node], rot) ^ mask.
# NOT and round constants only change mask, which leaves differences unchanged
# and only flips the sign of a linear correlation.

def _rotl(x, r):
    r %= N
    return ((x << r) | (x >> (N - r))) & M if r else x


class Graph:
    def __init__(self):
        self.ops = []          # (kind, ref_a, ref_b) with kind in add, xor, and
        self.n_inputs = 0

    def inp(self):
        self.ops.append(("in", None, None))
        self.n_inputs += 1
        return (len(self.ops) - 1, 0, 0)

    def op(self, kind, a, b):
        self.ops.append((kind, a, b))
        return (len(self.ops) - 1, 0, 0)

    @staticmethod
    def rot(a, r):
        node, rr, m = a
        return (node, (rr + r) % N, _rotl(m, r))

    @staticmethod
    def neg(a):
        node, rr, m = a
        return (node, rr, m ^ M)

    @staticmethod
    def const(a, c):
        node, rr, m = a
        return (node, rr, m ^ c)

    def evaluate(self, inputs, outputs):
        vals, it = [], iter(inputs)
        ref = lambda a: _rotl(vals[a[0]], a[1]) ^ a[2]
        for kind, a, b in self.ops:
            if kind == "in":
                vals.append(next(it))
            elif kind == "add":
                vals.append((ref(a) + ref(b)) & M)
            elif kind == "xor":
                vals.append(ref(a) ^ ref(b))
            else:
                vals.append(ref(a) & ref(b))
        return [ref(o) for o in outputs], vals


def build(rounds, first_round=0):
    """Graph for `rounds` rounds of Leapfrog-512 v3; returns (graph, outputs)."""
    g = Graph()
    C = lf.CELLS
    P = [g.inp() for _ in range(C)]
    V = [g.inp() for _ in range(C)]

    def kick(P, V):
        out = []
        for i in range(C):
            s = g.op("add", P[i], g.rot(P[(i + 1) % C], lf.ROT_A[i]))
            f = g.op("xor", g.rot(s, lf.ROT_B[i]), P[(i + 3) % C])
            f = g.op("add", f, g.rot(P[(i + 5) % C], lf.ROT_E[i]))
            f = g.op("xor", f, g.op("and", P[(i + 2) % C], g.neg(P[(i + 6) % C])))
            f = g.op("add", f, g.rot(g.op("and", P[(i + 4) % C], P[(i + 7) % C]), lf.ROT_F[i]))
            out.append(g.op("add", V[i], f))
        return out

    def drift(P, V):
        out = []
        for i in range(C):
            h = g.rot(g.op("add", V[i - 1], V[i]), lf.ROT_D[i])
            h = g.op("add", h, V[(i + 4) % C])
            h = g.op("xor", h, g.op("and", V[(i + 2) % C], g.neg(V[(i + 6) % C])))
            h = g.op("add", h, g.rot(g.op("and", V[(i + 3) % C], V[(i + 5) % C]), lf.ROT_F[i]))
            out.append(g.op("xor", P[i], h))
        return out

    for r in range(first_round, first_round + rounds):
        V = kick(P, V)
        P = drift(P, V)
        V = kick(P, V)
        P = P[-1:] + P[:-1]
        V = V[-3:] + V[:-3]
        P[0] = g.const(P[0], lf.RC[r % len(lf.RC)])
    return g, P + V


# ---------------------------------------------------------------------------
# Local rules, as clauses; small word sizes are checked against brute force in tests
# ---------------------------------------------------------------------------

def _parity_clauses(model, lits, parity, enforce=None):
    """Clauses forcing XOR(lits) == parity (optionally only when `enforce` is true)."""
    k = len(lits)
    for bits in range(1 << k):
        if bin(bits).count("1") % 2 != parity:
            # forbid this assignment
            clause = [lits[j].Not() if bits >> j & 1 else lits[j] for j in range(k)]
            if enforce is not None:
                clause.append(enforce.Not())
            model.AddBoolOr(clause)


def diff_add(model, x, y, z, n=N):
    """Lipmaa-Moriai: weight literals for the XOR differential (x, y) -> z of addition."""
    w = []
    _parity_clauses(model, [x[0], y[0], z[0]], 0)
    for i in range(n - 1):
        e = model.NewBoolVar("")            # x_i = y_i = z_i
        model.AddBoolOr([e.Not(), x[i].Not(), y[i]])
        model.AddBoolOr([e.Not(), x[i], y[i].Not()])
        model.AddBoolOr([e.Not(), x[i].Not(), z[i]])
        model.AddBoolOr([e.Not(), x[i], z[i].Not()])
        model.AddBoolOr([e, x[i], y[i], z[i]])
        model.AddBoolOr([e, x[i].Not(), y[i].Not(), z[i].Not()])
        _parity_clauses(model, [x[i + 1], y[i + 1], z[i + 1], y[i]], 0, enforce=e)
        w.append(e.Not())
    return w


def diff_and(model, x, y, z, n=N):
    """AND: an output difference needs an input difference; each such bit costs 1."""
    w = []
    for i in range(n):
        a = model.NewBoolVar("")            # a = x_i or y_i
        model.AddBoolOr([a.Not(), x[i], y[i]])
        model.AddImplication(x[i], a)
        model.AddImplication(y[i], a)
        model.AddImplication(z[i], a)
        w.append(a)
    return w


def lin_add(model, u, v, w, n=N):
    """Wallen: weight literals for masks u (on x), v (on y), w (on x + y).
    With c_{n-1} = 0 and c_{i-1} = c_i ^ u_i ^ v_i ^ w_i, the correlation is
    nonzero iff u ^ w and v ^ w are covered by c, and then |corr| = 2^-wt(c)."""
    c = [None] * n
    c[n - 1] = model.NewConstant(0)
    for i in range(n - 1, 0, -1):
        c[i - 1] = model.NewBoolVar("")
        _parity_clauses(model, [c[i - 1], c[i], u[i], v[i], w[i]], 0)
    for i in range(n):
        model.AddBoolOr([c[i], u[i].Not(), w[i]])
        model.AddBoolOr([c[i], u[i], w[i].Not()])
        model.AddBoolOr([c[i], v[i].Not(), w[i]])
        model.AddBoolOr([c[i], v[i], w[i].Not()])
    return c[:n - 1]


def lin_and(model, u, v, w, n=N):
    """AND: input masks must lie under the output mask; each output mask bit costs 1."""
    for i in range(n):
        model.AddImplication(u[i], w[i])
        model.AddImplication(v[i], w[i])
    return list(w)


# ---------------------------------------------------------------------------
# Whole-permutation models
# ---------------------------------------------------------------------------

def _model():
    from ortools.sat.python import cp_model
    return cp_model, cp_model.CpModel()


def diff_model(rounds, first_round=0, consistent=True):
    cp_model, m = _model()
    g, outs = build(rounds, first_round)
    D = []                                    # D[node][bit] difference literal
    bit = lambda a, i: D[a[0]][(i - a[1]) % N]
    weights = []
    values = {}                               # value bits read by AND gates, shared between gates

    def val(a, i):
        node, rot, mask = a
        key = (node, (i - rot) % N)
        if key not in values:
            values[key] = m.NewBoolVar("")
        return values[key].Not() if mask >> i & 1 else values[key]

    for kind, a, b in g.ops:
        z = [m.NewBoolVar("") for _ in range(N)]
        if kind == "add":
            weights += diff_add(m, [bit(a, i) for i in range(N)], [bit(b, i) for i in range(N)], z)
        elif kind == "xor":
            for i in range(N):
                _parity_clauses(m, [bit(a, i), bit(b, i), z[i]], 0)
        elif kind == "and":
            x, y = [bit(a, i) for i in range(N)], [bit(b, i) for i in range(N)]
            weights += diff_and(m, x, y, z)
            if consistent:
                # exact output difference given the input values:
                # dz = dx*y ^ x*dy ^ dx*dy, with one value bit per node bit shared by all gates
                for i in range(N):
                    terms = [_and2(m, x[i], val(b, i)), _and2(m, val(a, i), y[i]), _and2(m, x[i], y[i])]
                    _parity_clauses(m, terms + [z[i]], 0)
        D.append(z)
    inputs = [D[k] for k in range(g.n_inputs)]
    m.AddBoolOr([x for word in inputs for x in word])
    m.Minimize(sum(weights))
    outputs = [[bit(o, i) for i in range(N)] for o in outs]
    return m, inputs, outputs, D, g


def lin_model(rounds, first_round=0, consistent=True):
    cp_model, m = _model()
    g, outs = build(rounds, first_round)
    W = [[m.NewBoolVar("") for _ in range(N)] for _ in g.ops]   # mask on each node's value
    uses = [[] for _ in g.ops]                # per node: list of (rot, literals in ref coordinates)
    weights = []

    def use(a):
        lits = [m.NewBoolVar("") for _ in range(N)]
        uses[a[0]].append((a[1], lits))
        return lits

    for k, (kind, a, b) in enumerate(g.ops):
        if kind == "in":
            continue
        if kind == "xor":
            uses[a[0]].append((a[1], W[k]))
            uses[b[0]].append((b[1], W[k]))
        elif kind == "add":
            weights += lin_add(m, use(a), use(b), W[k])
        else:
            weights += lin_and(m, use(a), use(b), W[k])
    outputs = [use(o) for o in outs]
    for k in range(len(g.ops)):
        for j in range(N):
            # node bit j appears as bit j + rot in each use
            terms = [lits[(j + rot) % N] for rot, lits in uses[k]]
            if len(terms) <= 4:
                _parity_clauses(m, terms + [W[k][j]], 0)
            else:
                _xor_chain(m, terms, W[k][j])
    inputs = W[:g.n_inputs]
    m.AddBoolOr([x for word in inputs for x in word])
    m.AddBoolOr([x for word in outputs for x in word])
    m.Minimize(sum(weights))
    return m, inputs, outputs, W, g


def _and2(m, a, b):
    t = m.NewBoolVar("")
    m.AddBoolOr([t.Not(), a]); m.AddBoolOr([t.Not(), b]); m.AddBoolOr([t, a.Not(), b.Not()])
    return t


def _xor_chain(m, terms, target):
    acc = terms[0]
    for t in terms[1:]:
        nxt = m.NewBoolVar("")
        _parity_clauses(m, [acc, t, nxt], 0)
        acc = nxt
    _parity_clauses(m, [acc, target], 0)


# ---------------------------------------------------------------------------
# Solving
# ---------------------------------------------------------------------------

def solve(kind, rounds, seconds=60.0, workers=16, first_round=0, log=False, consistent=True):
    from ortools.sat.python import cp_model
    m, inputs, outputs, nodes, g = (diff_model if kind == "diff" else lin_model)(rounds, first_round, consistent)
    s = cp_model.CpSolver()
    s.parameters.max_time_in_seconds = seconds
    s.parameters.num_workers = workers
    s.parameters.log_search_progress = log
    t = time.time()
    status = s.Solve(m)
    word = lambda lits: sum(int(s.BooleanValue(x)) << i for i, x in enumerate(lits))
    res = {"kind": kind, "rounds": rounds, "status": s.StatusName(status),
           "bound": s.BestObjectiveBound(), "seconds": round(time.time() - t, 1)}
    if status in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        res["weight"] = s.ObjectiveValue()
        res["input"] = [word(w) for w in inputs]
        res["output"] = [word(w) for w in outputs]
        res["nodes"] = [word(w) for w in nodes]
    return res


def empirical_diff(res, pairs, rng=random):
    """Fraction of random pairs with the trail's input difference that follow every step."""
    g, outs = build(res["rounds"])
    want, hits_out, hits_trail = res["nodes"], 0, 0
    for _ in range(pairs):
        x = [rng.getrandbits(32) for _ in range(16)]
        y = [a ^ d for a, d in zip(x, res["input"])]
        ox, vx = g.evaluate(x, outs)
        oy, vy = g.evaluate(y, outs)
        hits_out += [a ^ b for a, b in zip(ox, oy)] == res["output"]
        hits_trail += all(a ^ b == d for a, b, d in zip(vx, vy, want))
    return hits_trail / pairs, hits_out / pairs


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("kind", choices=["diff", "lin"])
    ap.add_argument("rounds", type=int)
    ap.add_argument("--time", type=float, default=60)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--log", action="store_true")
    ap.add_argument("--independent", action="store_true", help="treat AND gates as independent")
    a = ap.parse_args()
    r = solve(a.kind, a.rounds, a.time, a.workers, log=a.log, consistent=not a.independent)
    print(f"{a.kind} rounds={a.rounds} status={r['status']} best={r.get('weight')} "
          f"proven_lower_bound={r['bound']} time={r['seconds']}s")
    if "input" in r:
        print("input ", " ".join(f"{w:08x}" for w in r["input"]))
        print("output", " ".join(f"{w:08x}" for w in r["output"]))


if __name__ == "__main__":
    main()
