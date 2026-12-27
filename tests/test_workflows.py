"""Tests for offline Bundled Demo, Custom Labelled (CSV & Zeek + leakage guard), and Unlabelled Scoring without IoT-23."""

import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis.common import ROOT
from aegis.custom_data import CustomDataError, load_custom_labelled, run_custom_study, score_unlabelled_offline
from aegis.demo import run_demo_study, sample_unlabelled_csv_text
from tests.test_output import _offline_connect


def _make_csv(path: Path, n: int = 30, prefix: str = "R") -> None:
    rows = ["uid,group,duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label"]
    for i in range(n):
        pos = i % 2 == 0
        rows.append(
            f"{prefix}{i},G{i % 4},{0.2 if pos else 3.1},{80 if pos else 1500},{20 if pos else 2400},"
            f"{2 if pos else 12},{1 if pos else 18},{'tcp' if pos else 'udp'},{'http' if pos else 'dns'},"
            f"{'S0' if pos else 'SF'},{'Malicious' if pos else 'Benign'}"
        )
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


class WorkflowTests(unittest.TestCase):
    def test_bundled_demo_runs_offline_without_iot23(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            with patch.object(socket.socket, "connect", _offline_connect):
                folder = run_demo_study(work=work, use_mcp=True)
            self.assertTrue((folder / "complete.json").is_file())
            self.assertTrue((folder / "Results.html").is_file())
            self.assertTrue((folder / "study.sqlite").is_file())

    def test_custom_labelled_leakage_rejection_and_coincident_patterns(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            tr = work / "train.csv"
            te_dup = work / "test_dup.csv"
            te_clean = work / "test_clean.csv"
            _make_csv(tr, 30, "TR")
            te_dup.write_text(tr.read_text(encoding="utf-8"), encoding="utf-8")
            _make_csv(te_clean, 20, "TE")

            # Identical file SHA-256 MUST be rejected as direct split leakage.
            with self.assertRaisesRegex(CustomDataError, "Direct split leakage"):
                load_custom_labelled(tr, te_dup)

            # Disjoint IDs succeed and report coincident feature patterns separately.
            ds = load_custom_labelled(tr, te_clean, id_col="uid")
            self.assertEqual(ds["origin"], "PRIVATE")
            self.assertIn("rate", ds["coincident_feature_patterns"])

            with patch.object(socket.socket, "connect", _offline_connect):
                folder = run_custom_study(tr, te_clean, work=work, id_col="uid")
            self.assertTrue((folder / "Results_Private.html").is_file())
            self.assertFalse((folder / "AegisMCP_Public.html").exists())

    def test_unlabelled_offline_without_iot23_and_metrics_csv_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            sample = work / "sample.csv"
            sample.write_text(sample_unlabelled_csv_text(15), encoding="utf-8")

            # Must work 100% offline with NO IoT-23 cache via Bundled Demo!
            with patch.object(socket.socket, "connect", _offline_connect):
                res = score_unlabelled_offline(sample, source="auto", work=work)
            self.assertEqual(res["source"], "demo")
            self.assertEqual(res["n"], 15)
            html_txt = Path(res["html_path"]).read_text(encoding="utf-8")
            self.assertIn("No Ground Truth", html_txt)

            # metrics.csv MUST be rejected with actionable explanation + Expected/Received columns.
            with self.assertRaises(CustomDataError) as ctx:
                score_unlabelled_offline(ROOT / "metrics.csv", source="demo", work=work)
            self.assertIn("metrics.csv", str(ctx.exception))
            self.assertIn("Expected", str(ctx.exception))
            self.assertIn("Received", str(ctx.exception))
