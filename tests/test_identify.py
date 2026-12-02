import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import identify  # Import follows the test path setup.

X = ("ok", "TLSv1.3", 29, False)
H = ("ok", "TLSv1.3", 4588, False)
HRR = ("ok", "TLSv1.3", 4588, True)
F = ("failed", None, None, None)

M = {"A": {"P0": X, "P1": X, "P3": X},     # classical only
     "B": {"P0": X, "P1": H, "P3": X},     # hybrid, accepts classical share
     "C": {"P0": X, "P1": H, "P3": HRR}}   # hybrid, HRR to hybrid
PROPS = {"A": {"kx": "classical", "hrr": "n/a"},
         "B": {"kx": "hybrid", "hrr": "no"},
         "C": {"kx": "hybrid", "hrr": "yes"}}


class T(unittest.TestCase):
    def test_same_observation_different_truth(self):
        ok, amb, _ = identify.determinable(M, PROPS, "kx", ["P0"])
        self.assertFalse(ok)
        self.assertEqual(set(amb[0]), {"A", "B", "C"})

    def test_extra_probe_resolves(self):
        self.assertTrue(identify.determinable(M, PROPS, "kx", ["P1"])[0])
        self.assertFalse(identify.determinable(M, PROPS, "hrr", ["P1"])[0])
        self.assertTrue(identify.determinable(M, PROPS, "hrr", ["P1", "P3"])[0])

    def test_minimum_sets(self):
        k, sets = identify.minimum_sets(M, PROPS, "kx", ["P0", "P1", "P3"])
        self.assertEqual((k, sets), (1, [["P1"]]))
        k, sets = identify.minimum_sets(M, PROPS, "hrr", ["P0", "P1", "P3"])
        self.assertEqual(k, 2)
        self.assertIn(["P1", "P3"], sets)

    def test_missing_observation_is_not_determinable(self):
        m = {"A": {"P0": X}, "B": {"P1": H}}
        ok, _, missing = identify.determinable(m, {"A": {"kx": 1}, "B": {"kx": 2}}, "kx", ["P1"])
        self.assertFalse(ok)
        self.assertEqual(missing, ["A"])

    def test_failed_is_an_observation(self):
        m = {"A": {"P2": F}, "B": {"P2": H}}
        self.assertTrue(identify.determinable(m, {"A": {"kx": "c"}, "B": {"kx": "h"}}, "kx", ["P2"])[0])

    def test_runs_on_batch1_hypotheses(self):
        import json
        with open(os.path.join(identify.ROOT, "manifests", "endpoints.json")) as source:
            man = json.load(source)
        m, props = identify.matrix_from_hypotheses(man)
        self.assertFalse(identify.determinable(m, props, "kx_capability", ["P0"])[0])
        self.assertTrue(identify.determinable(m, props, "kx_capability", ["P1"])[0])
