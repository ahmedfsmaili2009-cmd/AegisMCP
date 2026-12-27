import asyncio
import unittest
import sqlite3
import tempfile
import hashlib
from pathlib import Path
from unittest.mock import patch
from aegis.mcp_tools import Reader, Scope, invoke
from aegis.investigator import investigate, transport
from aegis.store import save
from aegis.ingestion import load
from aegis.study import study


class Tools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.tmp.name)
        cls.s = study("test-run", load())
        cls.db = save(cls.folder, cls.s)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_t10(self):
        out = asyncio.run(investigate(self.folder))
        self.assertEqual(out["mode"], "MCP in-memory", out)
        self.assertEqual(sum(i["ok"] for i in out["calls"][-5:]), 5)

        async def reject():
            rd = Reader(self.folder, Scope())
            with self.addCleanupOrClose(rd):
                async with transport(rd) as client:
                    for args in [
                        dict(capture=21, budget=20),
                        dict(capture=44, budget=0),
                        dict(capture=44, budget=20, path="x"),
                        dict(capture="44", budget=20),
                    ]:
                        with self.assertRaises(ValueError):
                            await invoke(client, "review_plan", args)
                    for args in [
                        dict(evidence_id="C44-0001", reveal=True),
                        dict(evidence_id="C21-0001"),
                        dict(evidence_id="C44-9999"),
                        dict(evidence_id="https://invalid"),
                    ]:
                        with self.assertRaises(ValueError):
                            await invoke(client, "evidence_row", args)
                    self.assertNotIn(
                        "truth",
                        await invoke(
                            client, "evidence_row", dict(evidence_id="C44-0001")
                        ),
                    )
            r = Reader(self.folder, Scope(revealed=frozenset(["C44-0001"])))
            with self.addCleanupOrClose(r):
                async with transport(r) as c:
                    self.assertIn(
                        "truth",
                        await invoke(c, "evidence_row", dict(evidence_id="C44-0001")),
                    )
                    self.assertNotIn(
                        "truth",
                        await invoke(c, "evidence_row", dict(evidence_id="C44-0002")),
                    )

        asyncio.run(reject())

    @staticmethod
    def addCleanupOrClose(r):
        from contextlib import closing

        return closing(r.db)

    def test_t11(self):
        digest = hashlib.sha256(self.db.read_bytes()).digest()
        rd = Reader(self.folder, Scope())
        with self.addCleanupOrClose(rd) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM labels")
        with patch("aegis.investigator.transport", side_effect=ModuleNotFoundError):
            self.assertEqual(
                asyncio.run(investigate(self.folder))["mode"], "Python fallback"
            )
        with patch("aegis.investigator.transport", side_effect=ConnectionError):
            self.assertEqual(
                asyncio.run(investigate(self.folder))["mode"], "Python fallback"
            )
        with self.assertRaises(FileExistsError):
            save(self.folder, self.s)
        self.assertEqual(digest, hashlib.sha256(self.db.read_bytes()).digest())
