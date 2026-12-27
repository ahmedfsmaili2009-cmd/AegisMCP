from pathlib import Path
import unittest
import tempfile
import shutil
import json
import socket
import hashlib
from unittest.mock import patch
from aegis.common import ROOT
from aegis.cli import run
from aegis.ingestion import CACHE


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}
_real_connect = socket.socket.connect


def _offline_connect(self, address, *a, **k):
    # On Windows, asyncio ProactorEventLoop uses socket.socketpair() over loopback
    # for its internal self-pipe. Block every non-loopback connection.
    host = address[0] if isinstance(address, tuple) else address
    if host not in _LOOPBACK:
        raise AssertionError(f"No network: {address!r}")
    return _real_connect(self, address, *a, **k)


def payload(path):
    return json.loads(
        path.read_text(encoding="utf-8")
        .split('<script id="data" type="application/json">')[1]
        .split("</script>")[0]
    )


class Output(unittest.TestCase):
    def test_t12(self):
        obj = payload(ROOT / "Preview.html")
        self.assertEqual(
            set(obj), {"public", "meta", "rows", "roc", "importance", "report"}
        )
        self.assertIs(obj["public"], True)
        self.assertEqual(len(obj["rows"]), 48)
        raw = json.dumps(obj)
        self.assertNotRegex(
            raw,
            r"(?i)id\.orig_h|id\.resp_h|C(21|44)-\d{4}|(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|/home/|[a-z]:\\\\|oauth|api[_-]?key|evidence_ids|detailed-label|\buid\b",
        )
        self.assertFalse(
            {"truth", "evidence", "examples", "fields", "labels"} & set(obj)
        )
        self.assertNotIn("C44-", (ROOT / "Preview.html").read_text(encoding="utf-8"))

    def test_t14(self):
        with tempfile.TemporaryDirectory(prefix="فحص إعادة ") as tmp:
            root = Path(tmp)
            shutil.copytree(CACHE, root / "data/cache")
            with patch.object(socket.socket, "connect", _offline_connect):
                a = run(False, True, root)
                digest = hashlib.sha256((a / "study.sqlite").read_bytes()).hexdigest()
                b = run(False, False, root)
            self.assertNotEqual(a, b)
            self.assertEqual(
                digest, hashlib.sha256((a / "study.sqlite").read_bytes()).hexdigest()
            )
            for name in ["metrics.csv", "importance.json", "examples.json"]:
                self.assertEqual((a / name).read_bytes(), (b / name).read_bytes())
            for item, mode in [(a, "MCP in-memory"), (b, "Python fallback")]:
                obj = payload(item / "Results.html")
                self.assertEqual(obj["report"]["mode"], mode)
                self.assertEqual(len(obj["evidence"]["21/original"]), 3286)
                self.assertEqual(len(obj["truth"]), 3523)
                self.assertTrue(
                    all("truth" not in r for r in obj["evidence"]["44/original"])
                )
                self.assertEqual(len(obj["rows"]), 48)
            public = payload(a / "AegisMCP_Public.html")
            self.assertFalse({"truth", "evidence", "examples"} & set(public))
            self.assertEqual(public["rows"], payload(a / "Results.html")["rows"])


class NoLabels(unittest.TestCase):
    def test_unlabelled(self):
        from aegis.score import score, parse_unlabelled

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shutil.copytree(CACHE, root / "data/cache")
            path = ROOT / "fixtures/unlabelled.csv"
            page = score(path, root).read_text(encoding="utf-8")
            self.assertIn("U00003", page)
            self.assertNotIn("precision", page)
            self.assertNotIn("tcp", page)
            bad = root / "bad.csv"
            bad.write_text(path.read_text().replace("duration", "label"))
            with self.assertRaises(ValueError):
                parse_unlabelled(bad)
