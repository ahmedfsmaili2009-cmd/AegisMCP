"""Verify offline socket/DNS guards deterministically without any real DNS or network calls."""

from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from aegis import ingestion as ing
from aegis.privacy import NetworkPolicy, PrivacyError, SessionMode
from tests.test_output import _offline_connect


def _blocked_getaddrinfo(*_args, **_kwargs):
    raise AssertionError("No DNS lookup permitted in offline guard test")


class OfflineGuard(unittest.TestCase):
    def test_offline_guard_blocks_external(self):
        with (
            patch.object(socket, "getaddrinfo", _blocked_getaddrinfo),
            patch.object(socket.socket, "connect", _offline_connect),
        ):
            with self.assertRaisesRegex(AssertionError, "No DNS lookup"):
                socket.getaddrinfo("example.com", 443)
            with self.assertRaisesRegex(AssertionError, "No network"):
                sock = socket.socket()
                try:
                    sock.connect(("192.0.2.1", 443))
                finally:
                    sock.close()
            with tempfile.TemporaryDirectory() as td:
                # Without explicit REFERENCE_SETUP policy/grant, ingestion fails closed immediately.
                with self.assertRaises(PrivacyError):
                    ing.fetch(21, online=True, cache=Path(td), retries=1)
                # With REFERENCE_SETUP policy, mocked DNS guard deterministically blocks external lookup.
                pol = NetworkPolicy(mode=SessionMode.REFERENCE_SETUP, private_workspace_active=False, work=Path(td))
                with self.assertRaisesRegex(AssertionError, "No DNS lookup"):
                    ing.fetch(21, online=True, cache=Path(td), policy=pol, retries=1)
