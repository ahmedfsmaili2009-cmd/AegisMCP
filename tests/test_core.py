import unittest
from unittest.mock import patch
from aegis import ingestion as ing
from aegis.features import XCOLS, missing, overlap
import pandas as pd
import numpy as np


class Capture(unittest.TestCase):
    def test_t02(self):
        entry = ing.MANIFEST["captures"]["21"]
        raw = ing.fetch(21)
        for b in (raw[:-100], b"x" + raw[1:]):
            with self.assertRaises(ing.InvalidLog):
                ing.verify(b, entry)
        for bad in (
            raw.replace(b"Benign", b"Unknown", 1),
            raw.replace(b"id.orig_h", b"fake", 1),
            raw[:400],
        ):
            with self.assertRaises(ing.InvalidLog):
                ing.parse(bad, entry)

    def test_t03(self):
        ds = ing.load()
        self.assertFalse(set(ing.CFG["train"]) & set(ing.CFG["test"]))
        for cid, (x, y) in ds.items():
            self.assertEqual(list(x.columns), XCOLS)
            self.assertTrue(
                set(XCOLS).isdisjoint("uid ts id.orig_h label detailed-label".split())
            )
            self.assertEqual(len(y), len(x))
        x = pd.concat([ds[i][0] for i in [8, 20]])
        for i in ds:
            xt, y = ds[i]
            print(
                i,
                len(xt),
                y.sum(),
                missing(xt),
                overlap(x, xt) if i in [21, 44] else "",
            )


class Models(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from aegis.models import training, fit

        cls.x, cls.y = training(ing.load())
        cls.models, cls.info = fit(cls.x, cls.y)

    def test_t04(self):
        probe = self.x.iloc[:4].copy()
        probe.loc[:, "service"] = "NEW_PROTOCOL"
        probe.loc[:, "orig_bytes"] = np.nan
        for p in self.models.values():
            transformed = p["features"].transform(probe)
            self.assertTrue(np.isfinite(transformed).all())
            np.testing.assert_allclose(
                transformed, p["features"].transform(probe.iloc[:, ::-1])
            )
            self.assertEqual(p.predict_proba(probe).shape, (4, 2))
            self.assertEqual(
                p["features"].named_transformers_["num"]["impute"].statistics_[1],
                self.x.orig_bytes.median(),
            )

    def test_t05(self):
        self.assertEqual(len(self.x), 13612)
        self.assertEqual(int(sum(map(int, self.y))), 8238)
        self.assertEqual(set(self.models), {"LR", "RF", "MLP"})
        print(self.info)


class Metrics(unittest.TestCase):
    def test_t06(self):
        from aegis.evaluation import evaluate

        for p, h, cap, loss in [(26, 19, 6, 1), (14, 14, 0, 0)]:
            y = [1] * h + [0] * (20 - h) + [1] * (p - h) + [0] * 15
            rows, _, _ = evaluate(-np.arange(len(y)), y, 44)
            r = rows[2]
            self.assertEqual((r["capacity"], r["ranking"], r["H"]), (cap, loss, h))
            self.assertEqual(r["tp"] + r["fp"] + r["tn"] + r["fn"], len(y))
            self.assertAlmostEqual(r["precision"], h / 20)
        for n in range(1, 10):
            for p in range(n + 1):
                for k in [1, 3, 10]:
                    r = evaluate(np.ones(n), [1] * p + [0] * (n - p), 21, [k])[0][0]
                    self.assertEqual(r["tie_low"], max(0, min(n, k) + p - n))
                    self.assertEqual(r["tie_high"], min(k, p))
                    self.assertLessEqual(r["tie_low"], r["H"])
                    self.assertLessEqual(r["H"], r["tie_high"])
                    self.assertEqual(r["capacity"] + r["ranking"], r["fn"])
                    self.assertEqual(r["tp"] + r["fp"], min(k, n))

    def test_t07(self):
        from aegis.evaluation import evaluate

        for y in [[0, 0], None, [1, 1], []]:
            r = evaluate([1, 2] if y != [] else [], y, 21)[0][0]
            self.assertIsNone(r["auc"])
            self.assertTrue(r["unavailable"])
            if y is None:
                self.assertIsNone(r["H"])
            if y == [0, 0]:
                self.assertIsNone(r["recall"])
                self.assertEqual(r["K"], 2)

    def test_order(self):
        from aegis.evaluation import evaluate

        with self.assertRaises(ValueError):
            evaluate([1, np.nan], [0, 1], 8)
        np.testing.assert_equal(
            evaluate([1, 1], [1, 0], 8)[2], evaluate([1, 1], [0, 1], 8)[2]
        )


class Robust(unittest.TestCase):
    def test_t08(self):
        from aegis.robustness import variants

        x, _ = ing.load()[44]
        orig = x.copy(deep=True)
        masked = variants(x)["masked"]
        self.assertTrue(masked[["orig_bytes", "resp_bytes"]].isna().all().all())
        pd.testing.assert_frame_equal(x, orig)
        cols = [c for c in XCOLS if c not in ["orig_bytes", "resp_bytes"]]
        pd.testing.assert_frame_equal(masked[cols], orig[cols])

    def test_t09(self):
        from aegis import evaluation as ev

        seen = []
        real = ev.order

        def order(*a):
            out = real(*a)
            seen.append("ranked")
            return out

        class Guard:
            def __array__(self, *args, **kwargs):
                if not seen:
                    raise RuntimeError("Premature label read")
                return np.array([1, 0])

        with patch.object(ev, "order", order):
            ev.evaluate([1, 2], Guard(), 44)
        from aegis.cases import select

        rank = {
            "LR": np.array([1, 2, 3]),
            "RF": np.array([3, 1, 2]),
            "MLP": np.array([1, 3, 2]),
        }
        self.assertEqual(select(44, rank, None, 1)["disagreement"], "C44-0001")
