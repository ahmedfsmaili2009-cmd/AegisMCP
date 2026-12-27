"""Offline regression check. Requires both requirement sets and cached IoT-23 logs."""

import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path[:0] = [str(root / "src"), str(root)]
MIN_TESTS = 60

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(str(root / "tests"))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(
        f"SUMMARY: run={result.testsRun} failures={len(result.failures)} "
        f"errors={len(result.errors)} skipped={len(result.skipped)}"
    )
    if result.skipped:
        for case, reason in result.skipped:
            print(f"  SKIPPED: {case} — {reason}")
    ok = result.wasSuccessful() and result.testsRun >= MIN_TESTS
    sys.exit(0 if ok else 1)
