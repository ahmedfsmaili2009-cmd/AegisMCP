"""Optional public lab checks, after caching both extension files."""

from pathlib import Path
import sys
import unittest

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "src"), str(root / "extensions")]
from run_lab import cached
from sms.experiment import analyze as sms
from timing.experiment import analyze as timing
from pe.experiment import analyze as pe
from study2.federated import simulate


class Labs(unittest.TestCase):
    def test_sms(self):
        o = sms(cached("sms", False))
        self.assertEqual(o["shared_groups"], 0)
        self.assertEqual(o["test"] + o["train"], 5574)
        for model in ["NB", "SVM"]:
            self.assertTrue(set(o["metrics"][model]) >= {"ham", "spam"})

    def test_timing(self):
        o = timing(cached("timing", False))
        self.assertEqual(o["participants"], 51)
        self.assertAlmostEqual(o["FRR"], o["false_reject"] / o["same_pairs"])
        self.assertAlmostEqual(o["FAR"], o["false_accept"] / o["other_pairs"])

    def test_pe(self):
        self.assertEqual(pe()["shared_families"], 0)
        with self.assertRaises(ValueError):
            pe(root / "fixtures/unlabelled.csv")

    def test_federated(self):
        out = simulate()
        self.assertEqual(sum(out["rows"]), 13612)
        self.assertEqual(len(out["metrics"]), 5)


if __name__ == "__main__":
    unittest.main()
