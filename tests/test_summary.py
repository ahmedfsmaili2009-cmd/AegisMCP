import unittest
import json
from pathlib import Path
from unittest.mock import Mock
from extensions.summary.draft import compose, QuotaExceeded


class Summary(unittest.TestCase):
    def test_t13(self):
        obj = json.loads(
            (Path(__file__).resolve().parents[1] / "docs/investigation.json").read_text(
                encoding="utf8"
            )
        )
        original = compose(obj)
        for exc in [TimeoutError, PermissionError, QuotaExceeded, ConnectionError]:
            outcome = compose(obj, Mock(side_effect=exc))
            self.assertEqual(outcome["state"], exc.__name__)
            self.assertIsNone(outcome["unverified_draft"])
            self.assertEqual(original["verified"], outcome["verified"])
        self.assertEqual(
            compose(obj, lambda _: "altered")["verified"], original["verified"]
        )
