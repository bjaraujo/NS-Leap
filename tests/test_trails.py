"""Checks for analysis/trails.py: the graph matches Leapfrog-512 exactly, and
every local trail rule matches brute force on small words. Needs OR-Tools
(pip install ortools); skipped without it."""

import math
import random
import unittest

from nsleap import leapfrog as lf
from analysis import trails as tr

try:
    from ortools.sat.python import cp_model
except ImportError:            # pip install ortools
    cp_model = None

n = 5
MASK = (1 << n) - 1


def enumerate_rule(rule):
    """All (a, b, c, weight) the clauses allow on n-bit words."""
    m = cp_model.CpModel()
    a, b, c = ([m.NewBoolVar("") for _ in range(n)] for _ in range(3))
    w = rule(m, a, b, c, n)
    s = cp_model.CpSolver()
    s.parameters.enumerate_all_solutions = True
    s.parameters.num_workers = 1
    found = {}

    class Cb(cp_model.CpSolverSolutionCallback):
        def on_solution_callback(self):
            word = lambda lits: sum(self.BooleanValue(x) << i for i, x in enumerate(lits))
            key = (word(a), word(b), word(c))
            wt = sum(self.BooleanValue(x) for x in w)
            assert key not in found, "auxiliary variables must be determined"
            found[key] = wt

    s.Solve(m, Cb())
    return found


def exact(table):
    """Map (a, b, c) -> weight for the nonzero entries of a probability/correlation table."""
    return {k: -math.log2(v) for k, v in table.items() if v > 0}


@unittest.skipIf(cp_model is None, "OR-Tools not installed (pip install ortools)")
class TestLocalRules(unittest.TestCase):
    def test_diff_add_is_lipmaa_moriai(self):
        dp = {}
        for a in range(1 << n):
            for b in range(1 << n):
                for x in range(1 << n):
                    for y in range(1 << n):
                        c = ((x + y) ^ ((x ^ a) + (y ^ b))) & MASK
                        dp[(a, b, c)] = dp.get((a, b, c), 0) + 1
        want = exact({k: v / 4 ** n for k, v in dp.items()})
        self.assertEqual(enumerate_rule(tr.diff_add), want)

    def test_diff_and(self):
        dp = {}
        for a in range(1 << n):
            for b in range(1 << n):
                for x in range(1 << n):
                    for y in range(1 << n):
                        c = (x & y) ^ ((x ^ a) & (y ^ b))
                        dp[(a, b, c)] = dp.get((a, b, c), 0) + 1
        want = exact({k: v / 4 ** n for k, v in dp.items()})
        self.assertEqual(enumerate_rule(tr.diff_and), want)

    def _corr(self, f):
        table = {}
        for u in range(1 << n):
            for v in range(1 << n):
                for w in range(1 << n):
                    s = sum(1 - 2 * (bin((u & x) ^ (v & y) ^ (w & f(x, y))).count("1") & 1)
                            for x in range(1 << n) for y in range(1 << n))
                    table[(u, v, w)] = abs(s) / 4 ** n
        return exact(table)

    def test_lin_add_is_wallen(self):
        self.assertEqual(enumerate_rule(tr.lin_add), self._corr(lambda x, y: (x + y) & MASK))

    def test_lin_and(self):
        self.assertEqual(enumerate_rule(tr.lin_and), self._corr(lambda x, y: x & y))


class TestGraph(unittest.TestCase):
    def test_graph_is_the_permutation(self):
        rng = random.Random(1)
        for rounds in (1, 2, lf.ROUNDS):
            g, outs = tr.build(rounds)
            for _ in range(5):
                x = [rng.getrandbits(32) for _ in range(16)]
                self.assertEqual(g.evaluate(x, outs)[0], lf.permute(x, rounds))


GALILEAN = [0] * 8 + [0x80000000] * 8     # top bit of every velocity word


def galilean_status(consistent):
    """Solve 1 round with the Galilean flip fixed at input and output."""
    m, ins, outs, _, _ = tr.diff_model(1, consistent=consistent)
    for words in (ins, outs):
        for lits, v in zip(words, GALILEAN):
            for i, x in enumerate(lits):
                m.Add(x == (v >> i & 1))
    s = cp_model.CpSolver()
    s.parameters.max_time_in_seconds = 300
    s.parameters.num_workers = 8
    st = s.Solve(m)
    return s.StatusName(st), (s.ObjectiveValue() if st == cp_model.OPTIMAL else None)


@unittest.skipIf(cp_model is None, "OR-Tools not installed (pip install ortools)")
class TestSearch(unittest.TestCase):
    def test_galilean_flip_needs_consistent_and_gates(self):
        """Treating AND gates as independent gives a 2^-16 Galilean trail per round.
        It is impossible: its AND conditions contradict each other, and random
        pairs never follow it. The consistent model rejects it."""
        self.assertEqual(galilean_status(False), ("OPTIMAL", 16))
        self.assertEqual(galilean_status(True)[0], "INFEASIBLE")

    def test_galilean_conditions_contradict(self):
        """For the flip to pass the drift, every cell needs the top bits of V[j] and
        V[j+4] to differ and those of V[j] and V[j+2] to differ. No assignment of the
        8 top bits does both: V0, V2, V4, V6 would have to alternate around a cycle
        of four and also differ across it."""
        ok = lambda t, j, k: (t >> j ^ t >> (j + k) % 8) & 1
        self.assertFalse(any(all(ok(t, j, 4) and ok(t, j, 2) for j in range(8)) for t in range(256)))
        rng = random.Random(5)
        for _ in range(1 << 10):
            x = [rng.getrandbits(32) for _ in range(16)]
            y = [a ^ d for a, d in zip(x, GALILEAN)]
            self.assertNotEqual([a ^ b for a, b in zip(lf.permute(x, 1), lf.permute(y, 1))], GALILEAN)


if __name__ == "__main__":
    unittest.main()
