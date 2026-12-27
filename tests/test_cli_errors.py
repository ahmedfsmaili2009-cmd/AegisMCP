"""Verify user-friendly CLI error exits with no raw tracebacks on missing data."""

import os
import subprocess
import sys
import tempfile
import unittest

from aegis.common import ROOT


class CliErrors(unittest.TestCase):
    def test_offline_without_cache_exits_2_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ)
            env["AEGIS_HOME"] = td
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "run.py"), "offline"],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("ERROR [input]", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
