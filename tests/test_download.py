"""Offline unit tests for chunked download, retry/backoff, integrity errors, and quarantine."""

import hashlib
import io
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from aegis import ingestion as ing
from aegis.privacy import NetworkPolicy, SessionMode


class _FakeResponse:
    def __init__(self, data: bytes, chunk_limit: int = 65536, content_length: int | None = None):
        self._stream = io.BytesIO(data)
        self._chunk_limit = chunk_limit
        self.headers = {}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(min(n, self._chunk_limit) if n > 0 else self._chunk_limit)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.calls = 0

    def open(self, url, timeout=35):
        self.calls += 1
        item = self._outcomes[min(self.calls - 1, len(self._outcomes) - 1)]
        if isinstance(item, BaseException):
            raise item
        return item


class DownloadTests(unittest.TestCase):
    def _entry(self, payload: bytes):
        return {
            "url": ing.FIXED_BASE + "CTU-IoT-Malware-Capture-99-1/bro/conn.log.labeled",
            "sha256": hashlib.sha256(payload).hexdigest(),
            "rows": 1,
            "positive": 0,
            "role": "test",
        }

    def _ref_policy(self, work: Path) -> NetworkPolicy:
        return NetworkPolicy(mode=SessionMode.REFERENCE_SETUP, private_workspace_active=False, work=work)

    def test_chunked_progress_and_atomic_write(self):
        payload = b"A" * 150_000
        entry = self._entry(payload)
        events = []
        opener = _FakeOpener([_FakeResponse(payload, chunk_limit=40_000, content_length=len(payload))])
        fake_manifest = {"captures": {"99": entry}}
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(ing, "MANIFEST", fake_manifest),
            patch.object(ing.urllib.request, "build_opener", return_value=opener),
        ):
            cache = Path(td)
            stale = cache / ".part-stale"
            stale.write_bytes(b"old")
            got = ing.fetch(99, online=True, cache=cache, progress=lambda c, d, t: events.append((c, d, t)), policy=self._ref_policy(cache))
            self.assertEqual(got, payload)
            self.assertFalse(stale.exists())
            self.assertTrue((cache / "99.log").is_file())
            self.assertGreaterEqual(len(events), 3)
            self.assertEqual(events[-1], (99, len(payload), len(payload)))
            self.assertEqual(opener.calls, 1)

    def test_retry_then_offline_error(self):
        payload = b"hello"
        entry = self._entry(payload)
        opener = _FakeOpener([urllib.error.URLError("down")])
        fake_manifest = {"captures": {"99": entry}}
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(ing, "MANIFEST", fake_manifest),
            patch.object(ing.urllib.request, "build_opener", return_value=opener),
            patch.object(ing.time, "sleep") as sleep_mock,
        ):
            with self.assertRaises(ing.DownloadError) as ctx:
                ing.fetch(99, online=True, cache=Path(td), retries=3, policy=self._ref_policy(Path(td)))
            self.assertTrue(ctx.exception.offline)
            self.assertEqual(opener.calls, 3)
            self.assertEqual(sleep_mock.call_count, 2)
            self.assertEqual(list(Path(td).glob(".part-*")), [])

    def test_retry_recovers_on_second_attempt(self):
        payload = b"recovered-bytes"
        entry = self._entry(payload)
        opener = _FakeOpener([TimeoutError("slow"), _FakeResponse(payload)])
        fake_manifest = {"captures": {"99": entry}}
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(ing, "MANIFEST", fake_manifest),
            patch.object(ing.urllib.request, "build_opener", return_value=opener),
            patch.object(ing.time, "sleep"),
        ):
            got = ing.fetch(99, online=True, cache=Path(td), retries=3, policy=self._ref_policy(Path(td)))
            self.assertEqual(got, payload)
            self.assertEqual(opener.calls, 2)

    def test_hash_mismatch_never_retries(self):
        good = b"expected-bytes"
        bad = b"corrupted-byte"
        entry = self._entry(good)
        opener = _FakeOpener([_FakeResponse(bad)])
        fake_manifest = {"captures": {"99": entry}}
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(ing, "MANIFEST", fake_manifest),
            patch.object(ing.urllib.request, "build_opener", return_value=opener),
        ):
            with self.assertRaises(ing.InvalidLog):
                ing.fetch(99, online=True, cache=Path(td), retries=3, policy=self._ref_policy(Path(td)))
            self.assertEqual(opener.calls, 1)
            self.assertFalse((Path(td) / "99.log").exists())

    def test_quarantine_renames_bad_cache_file(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            p = cache / "21.log"
            p.write_bytes(b"bad")
            moved = ing.quarantine(21, cache=cache)
            self.assertIsNotNone(moved)
            self.assertFalse(p.exists())
            self.assertTrue(moved.is_file())
            self.assertTrue(moved.name.startswith("21.log.bad-"))
            self.assertEqual(moved.read_bytes(), b"bad")

    def test_temp_cleanup_on_write_failure(self):
        payload = b"ok-bytes"
        entry = self._entry(payload)
        opener = _FakeOpener([_FakeResponse(payload)])
        fake_manifest = {"captures": {"99": entry}}
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(ing, "MANIFEST", fake_manifest),
            patch.object(ing.urllib.request, "build_opener", return_value=opener),
            patch.object(Path, "replace", side_effect=OSError("disk full")),
        ):
            with self.assertRaises(OSError):
                ing.fetch(99, online=True, cache=Path(td), policy=self._ref_policy(Path(td)))
            self.assertEqual(list(Path(td).glob(".part-*")), [])
