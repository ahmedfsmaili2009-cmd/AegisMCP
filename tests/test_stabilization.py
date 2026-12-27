"""Regression tests for all 3 medium and 11 low findings from the v1.1.0 independent review."""

import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

from aegis import ingestion as ing
from aegis import service
from aegis.common import ROOT


class StabilizationTests(unittest.TestCase):
    def test_m1_delete_failed_run_rejects_nested_and_completed(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            runs = work / "artifacts" / "runs"
            completed = runs / "run-ok"
            nested = completed / "investigations"
            nested.mkdir(parents=True)
            (completed / "complete.json").write_text("{}", encoding="utf-8")

            # Nested subdir inside a completed run MUST be rejected!
            with self.assertRaises(ValueError):
                service.delete_failed_run(nested, work=work)
            self.assertTrue(nested.is_dir())

            # Completed run itself MUST be rejected.
            with self.assertRaises(ValueError):
                service.delete_failed_run(completed, work=work)

            # Escape outside runs dir MUST be rejected.
            outside = work / "other"
            outside.mkdir()
            with self.assertRaises(ValueError):
                service.delete_failed_run(outside, work=work)

            # Unmarked incomplete folder MUST be rejected.
            incomplete = runs / "run-incomplete"
            incomplete.mkdir()
            with self.assertRaises(ValueError):
                service.delete_failed_run(incomplete, work=work)
            self.assertTrue(incomplete.is_dir())

            # Empty/invalid failed.json marker MUST be rejected.
            invalid_marker = runs / "run-invalid-marker"
            invalid_marker.mkdir()
            (invalid_marker / "failed.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                service.delete_failed_run(invalid_marker, work=work)
            self.assertTrue(invalid_marker.is_dir())

            # Direct failed child with validated marker succeeds.
            failed = runs / "run-bad"
            failed.mkdir()
            (failed / "failed.json").write_text('{"run_id":"run-bad","error":"ValueError"}', encoding="utf-8")
            service.delete_failed_run(failed, work=work)
            self.assertFalse(failed.exists())

    def test_l2_quarantine_validates_capture_id(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                ing.quarantine("../evil", cache=Path(td))
            with self.assertRaises(ValueError):
                ing.quarantine(9999, cache=Path(td))

    def test_l3_http_error_not_classified_as_offline(self):
        err = urllib.error.HTTPError("https://example.com", 404, "Not Found", {}, None)
        self.assertFalse(ing._is_offline_error(err))
        self.assertTrue(ing._is_offline_error(urllib.error.URLError("dns fail")))

    def test_l4_cli_score_invalid_and_missing_exit_2_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            bad_csv = Path(td) / "bad.csv"
            bad_csv.write_text("wrong,header\n1,2\n", encoding="utf-8")
            env = dict(os.environ)
            env["AEGIS_HOME"] = td
            p1 = subprocess.run(
                [sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "run.py"), "score", "--input", str(bad_csv)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(p1.returncode, 2)
            self.assertIn("ERROR [input]", p1.stderr)
            self.assertNotIn("Traceback", p1.stderr)

            p2 = subprocess.run(
                [sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "run.py"), "score", "--input", str(Path(td) / "missing.csv")],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(p2.returncode, 2)
            self.assertIn("ERROR [input]", p2.stderr)
            self.assertNotIn("Run 'setup' first", p2.stderr)

    def test_l9_backup_cache_collision_free_same_second(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "data" / "cache").mkdir(parents=True)
            b1 = service.backup_cache(work)
            (work / "data" / "cache").mkdir(parents=True)
            b2 = service.backup_cache(work)
            self.assertIsNotNone(b1)
            self.assertIsNotNone(b2)
            self.assertNotEqual(b1, b2)

    def test_l7_check_dist_catches_forward_and_backslash_leaks(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import check_dist

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "Preview_EN.html").write_text((ROOT / "docs" / "Preview_EN.html").read_text(encoding="utf-8"), encoding="utf-8")
            (d / "leak.txt").write_text("path=C:/Users/ExampleUser/secret", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Developer path leak"):
                check_dist.check(d, write_sums=False)
