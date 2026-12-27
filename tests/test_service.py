"""Unit tests for the Qt-free service façade, blind reveal guard, leakage guard, and AEGIS_HOME."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis import models as aegis_models
from aegis import service
from aegis.common import ROOT
from aegis.ingestion import CACHE


class ServiceTests(unittest.TestCase):
    def _temp_with_run(self):
        td = tempfile.TemporaryDirectory(prefix="Aegis خدمة ")
        root = Path(td.name)
        shutil.copytree(CACHE, root / "data" / "cache")
        folder = service.run_study(online=False, use_mcp=True, work=root)
        return td, root, folder

    def test_service_lifecycle_and_blind_guard(self):
        td, root, folder = self._temp_with_run()
        try:
            self.assertTrue(service.cache_ready(root))
            status = service.cache_status(root)
            self.assertEqual(len(status), 4)
            self.assertTrue(all(item["verified"] for item in status))

            runs = service.list_runs(root)
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["state"], "complete")
            self.assertEqual(runs[0]["mode"], "MCP in-memory")

            loaded = service.load_run(folder)
            self.assertEqual(len(loaded["rows"]), 48)
            self.assertIsInstance(loaded["rows"][0]["H"], int)
            self.assertIsInstance(loaded["rows"][0]["precision"], float)
            self.assertIn("21/original/LR", loaded["roc"])
            self.assertIn("44/RF", loaded["importance"])
            self.assertTrue(loaded["investigation_md"])

            inv = service.investigate_scope(folder, 44, 20, "MLP", "masked", use_mcp=True)
            self.assertTrue(Path(inv["path"]).is_file())
            self.assertEqual(inv["report"]["mode"], "MCP in-memory")

            q = service.blind_queue(folder, 44, "original", "RF", 20)
            self.assertEqual(len(q["eids"]), 20)
            self.assertTrue(all("truth" not in r for r in q["rows"]))

            # Partial decisions MUST be refused.
            partial = {q["eids"][0]: "review"}
            with self.assertRaises(ValueError):
                service.reveal(folder, partial, 44, "original", "RF", 20)

            # Invalid choice MUST be refused.
            bad_choice = {eid: "maybe" for eid in q["eids"]}
            with self.assertRaises(ValueError):
                service.reveal(folder, bad_choice, 44, "original", "RF", 20)

            # Complete decisions succeed and match expected RF/44/20 hits (18).
            full = {eid: ("review" if i < 10 else "dismiss") for i, eid in enumerate(q["eids"])}
            revealed = service.reveal(folder, full, 44, "original", "RF", 20)
            self.assertEqual(revealed["hits"], 18)
            self.assertEqual(revealed["reviewed"], 10)
            self.assertEqual(revealed["dismissed"], 10)
        finally:
            td.cleanup()

    def test_training_uses_only_train_captures(self):
        seen_len = []
        real_fit = aegis_models.fit

        def spy_fit(x, y):
            seen_len.append(len(x))
            self.assertEqual(len(x), 13612)
            self.assertEqual(int(y.sum()), 8238)
            return real_fit(x, y)

        from aegis.ingestion import load
        from aegis.study import study

        with patch("aegis.study.fit", side_effect=spy_fit):
            res = study("leak-check", load(False, CACHE))
        self.assertEqual(seen_len, [13612])
        self.assertEqual(len(res["rows"]), 48)

    def test_aegis_home_override(self):
        with tempfile.TemporaryDirectory(prefix="Aegis بيت ") as td:
            env = dict(os.environ)
            env["AEGIS_HOME"] = td
            out = subprocess.check_output(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-X",
                    "utf8",
                    "-c",
                    f"import sys; sys.path.insert(0, {str(ROOT / 'src')!r}); from aegis.common import WORK; print(WORK)",
                ],
                env=env,
                text=True,
                encoding="utf-8",
            ).strip()
            self.assertEqual(Path(out).resolve(), Path(td).resolve())

    def test_failed_run_recorded_and_deletable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(FileNotFoundError):
                service.run_study(online=False, use_mcp=True, work=root)
            runs = service.list_runs(root)
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["state"], "failed")
            service.delete_failed_run(runs[0]["folder"], work=root)
            self.assertEqual(service.list_runs(root), [])
