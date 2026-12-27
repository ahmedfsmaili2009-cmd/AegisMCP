"""Comprehensive v1.2.1 security, privacy gateway, MCP 2025-11-25, settings, validation, and Qt tests."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import numpy as np
from sklearn.metrics import roc_auc_score

from aegis import (
    credentials,
    custom_data,
    mcp_client,
    mcp_tools,
    privacy,
    providers,
    public_help,
    worker,
)
from aegis.common import ROOT
from aegis_app import settings as app_settings
from tests.test_output import _offline_connect


def _write_synth_dataset(path: Path, canary: str, rows: int = 32, *, extra_group: bool = False) -> None:
    hdr = "uid,duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label"
    if extra_group:
        hdr += ",grp"
    lines = [hdr]
    for i in range(rows):
        is_pos = i % 2 == 0
        uid = f"{canary}-{i:04d}"
        dur = f"{0.15 + (i % 4) * 0.1:.3f}" if is_pos else f"{2.2 + (i % 5) * 0.3:.3f}"
        ob = str(40 + i) if is_pos else str(1400 + i * 20)
        rb = str(10 + i) if is_pos else str(2600 + i * 25)
        op = str(2 + (i % 3)) if is_pos else str(10 + (i % 6))
        rp = str(1) if is_pos else str(14 + (i % 4))
        proto = "tcp" if is_pos else "udp"
        svc = "http" if is_pos else "dns"
        st = "S0" if is_pos else "SF"
        lbl = "Malicious" if is_pos else "Benign"
        row = f"{uid},{dur},{ob},{rb},{op},{rp},{proto},{svc},{st},{lbl}"
        if extra_group:
            row += f",G{i // 8}"
        lines.append(row)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class V121CoreSecurityTests(unittest.TestCase):
    def test_roc_auc_synthetic_example_math_and_bilingual_text(self):
        n = 100
        scores = np.linspace(1.0, 0.01, n)
        for ranks_list, expected_auc in (([1, 2, 3, 4, 11], 0.9874), ([7, 8, 9, 10, 100], 0.7495)):
            y = np.zeros(n, dtype=int)
            for r in ranks_list:
                y[r - 1] = 1
            self.assertAlmostEqual(float(y[:10].sum() / 10.0), 0.40, places=6)
            self.assertAlmostEqual(round(float(roc_auc_score(y, scores)), 4), expected_auc, places=4)
        for lang in ("en", "ar"):
            ex = public_help.get_offline_answer("roc_auc", lang)["synthetic_example"]
            self.assertIn("0.9874", ex)
            self.assertIn("0.7495", ex)
            self.assertIn("0.40", ex)

    def test_local_explain_deterministic_and_rank_only(self):
        row = {
            "capture": 44,
            "model": "RF",
            "variant": "original",
            "budget": 20,
            "N": 100,
            "P": 26,
            "K": 20,
            "H": 18,
            "fn": 8,
            "capacity": 6,
            "ranking": 2,
            "precision": 0.9,
            "recall": 18 / 26,
            "tie_low": 18,
            "tie_high": 18,
            "delta_hits": -1,
        }
        exp = public_help.explain_row_locally(row, lang="en", evidence_ref="local://study.sqlite#evidence/44/original")
        self.assertEqual(exp["source"], "local_deterministic")
        self.assertIn("18 of 26", exp["text"])
        self.assertIn("Capacity miss max(P-K, 0) = 6", exp["text"])
        self.assertIn("Ranking miss min(P, K)-H = 2", exp["text"])

        unlab = public_help.explain_unlabelled_locally(
            flow_id="U00007", ranks={"LR": 3, "RF": 1, "MLP": 5}, total_rows=25, lang="en"
        )
        self.assertEqual(unlab["source"], "local_deterministic_rank_only")
        self.assertIn("unavailable", unlab["text"].lower())

    def test_strict_settings_rejects_string_false_and_null_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            raw = {
                "language": "en",
                "theme": "light",
                "use_mcp": True,
                "retention_days": 30,
                "reduced_motion": "false",
                "providers": {
                    "ollama": {
                        "enabled": "false",
                        "model_id": "llama3",
                        "endpoint": "http://127.0.0.1:11434",
                        "timeout_seconds": None,
                        "max_tokens": "bad",
                    }
                },
                "mcp_connections": [
                    {
                        "conn_id": "m1",
                        "name": "Local",
                        "url": "http://127.0.0.1:9999/mcp",
                        "enabled": "false",
                        "timeout_seconds": None,
                        "approved_tools": "not-a-list",
                    }
                ],
            }
            (work / "settings.json").write_text(json.dumps(raw), encoding="utf-8")
            cfg = app_settings.load_settings(work)
            self.assertFalse(cfg.reduced_motion)
            self.assertFalse(cfg.providers["ollama"]["enabled"])
            self.assertEqual(cfg.providers["ollama"]["timeout_seconds"], 30)
            self.assertEqual(cfg.providers["ollama"]["max_tokens"], 512)
            self.assertFalse(cfg.mcp_connections[0]["enabled"])
            self.assertEqual(cfg.mcp_connections[0]["timeout_seconds"], 20)
            self.assertEqual(cfg.mcp_connections[0]["approved_tools"], [])

    def test_worker_cannot_self_grant_network_or_setup(self):
        class _Q:
            def __init__(self):
                self.msgs = []

            def put(self, m):
                self.msgs.append(m)

        with tempfile.TemporaryDirectory() as td:
            try:
                for task, extra in (
                    ("public_help_remote", {"provider_id": "ollama", "model_id": "m", "topic_id": "roc_auc"}),
                    ("provider_test", {"provider_id": "ollama", "endpoint": "http://127.0.0.1:11434"}),
                    ("provider_discover", {"provider_id": "ollama", "endpoint": "http://127.0.0.1:11434"}),
                    ("mcp_discover", {"conn_id": "m1", "url": "http://127.0.0.1:9999/mcp"}),
                    ("setup", {"use_mcp": True}),
                ):
                    q = _Q()
                    worker.worker_main(task, {"work": td, **extra}, q)
                    self.assertTrue(q.msgs, task)
                    last = q.msgs[-1]
                    self.assertEqual(last["type"], "error", f"{task}: {last}")
                    self.assertEqual(last["kind"], "privacy", f"{task}: {last}")
            finally:
                from aegis.logs import close_logging

                close_logging()

    def test_mcp_2025_11_25_strict_rejections(self):
        # Oversized SSE event count
        sse_many = "\n\n".join('data: {"jsonrpc":"2.0","id":"1","result":{}}' for _ in range(55)).encode("utf-8")
        with self.assertRaises(privacy.PrivacyError):
            mcp_client._parse_mcp_response(sse_many, "text/event-stream", expected_id="1")

        # Mismatched RPC ID
        with self.assertRaises(ValueError):
            mcp_client._parse_mcp_response(b'{"jsonrpc":"2.0","id":"wrong","result":{}}', "application/json", expected_id="right")

        # Wrong negotiated protocol version
        class _BadVer(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {"protocolVersion": "2024-01-01"}}).encode("utf-8"))

            def log_message(self, *_args) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _BadVer)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                pol = privacy.NetworkPolicy(mode=privacy.SessionMode.PUBLIC_HELP, private_workspace_active=False, work=Path(td))
                with self.assertRaises(privacy.PrivacyError):
                    mcp_client.discover_http_tools("c", f"http://127.0.0.1:{srv.server_address[1]}/mcp", pol)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_custom_data_validation_and_memory_guard(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Duplicate headers rejected
            dup = d / "dup.csv"
            dup.write_text("duration,Duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label\n", encoding="utf-8")
            with self.assertRaises(custom_data.CustomDataError):
                custom_data.load_custom_labelled(dup)

            # Non-finite numeric rejected
            nanf = d / "nan.csv"
            nanf.write_text(
                "duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label\n"
                "nan,10,10,1,1,tcp,http,SF,Benign\n",
                encoding="utf-8",
            )
            with self.assertRaises(custom_data.CustomDataError):
                custom_data.load_custom_labelled(nanf)

            # Missing requested column rejected
            ok_csv = d / "ok.csv"
            _write_synth_dataset(ok_csv, "ID", rows=20, extra_group=True)
            with self.assertRaises(custom_data.CustomDataError):
                custom_data.load_custom_labelled(ok_csv, label_col="does_not_exist")
            with self.assertRaises(custom_data.CustomDataError):
                custom_data.load_custom_labelled(ok_csv, group_col="missing_grp")

            # Empty ID cell rejected
            empty_id = d / "empty_id.csv"
            empty_id.write_text(
                "uid,duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label\n"
                ",0.2,10,10,1,1,tcp,http,SF,Benign\n",
                encoding="utf-8",
            )
            with self.assertRaises(custom_data.CustomDataError):
                custom_data.load_custom_labelled(empty_id, id_col="uid")

            # Shared ID rejected in automatic split
            shared = d / "shared.csv"
            rows = ["uid,duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label"]
            for i in range(20):
                rows.append(f"SAME-{i % 2},0.5,10,10,1,1,tcp,http,SF,{'Malicious' if i % 2 else 'Benign'}")
            shared.write_text("\n".join(rows) + "\n", encoding="utf-8")
            with self.assertRaises(custom_data.CustomDataError):
                custom_data.load_custom_labelled(shared, id_col="uid")

            # Dense matrix memory guard triggers before fit()
            with (
                patch.object(custom_data, "MAX_DENSE_MATRIX_BYTES", 100),
                self.assertRaises(custom_data.CustomDataError),
            ):
                custom_data.load_custom_labelled(ok_csv, group_col="grp")

            # Evidence ID beyond 9999 accepted inside scope (wrong capture rejected)
            class _DummyReader(mcp_tools.Reader):
                def __init__(self):
                    self.scope = mcp_tools.Scope(cid=44, budget=20, model="RF", variant="original")

            dr = _DummyReader()
            dr.check("evidence_row", {"evidence_id": "C44-10000"})
            with self.assertRaises(ValueError):
                dr.check("evidence_row", {"evidence_id": "C21-10000"})
            with self.assertRaises(ValueError):
                dr.check("evidence_row", {"evidence_id": "C44-12345678"})

    def test_sanitize_error_audit_bounds_and_retention(self):
        dirty = r"Failed C:\Users\ExampleUser\secret.csv Bearer sk-abc123456789 https://user:pw@example.com/p?api_key=xyz"
        clean = privacy.sanitize_error_message(dirty)
        self.assertNotIn("ExampleUser", clean)
        self.assertNotIn("sk-abc123456789", clean)
        self.assertNotIn("user:pw", clean)
        self.assertNotIn("api_key=xyz", clean)

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            audit_file = work / "logs" / "privacy_audit.jsonl"
            audit_file.parent.mkdir(parents=True)
            keep_file = work / "keep.txt"
            keep_file.write_text("do not delete", encoding="utf-8")
            old_line = json.dumps({"time_utc": "2020-01-01T00:00:00+00:00", "mode": "PRIVATE_OFFLINE", "purpose": "x", "host": "", "method": "", "decision": "BLOCKED", "reason": "old"})
            new_line = json.dumps({"time_utc": "2026-12-26T00:00:00+00:00", "mode": "PRIVATE_OFFLINE", "purpose": "x", "host": "", "method": "", "decision": "DIAGNOSTIC", "reason": "new"})
            audit_file.write_text(old_line + "\n" + new_line + "\n", encoding="utf-8")
            removed = privacy.prune_audit(work, retention_days=30)
            self.assertEqual(removed, 1)
            self.assertEqual(len(privacy.read_audit(work, limit=10)), 1)
            self.assertTrue(keep_file.is_file())

    def test_two_datasets_proxy_equivalence_and_custom_24_rows_html(self):
        proxy_hits: list[str] = []
        mock_hits: list[dict] = []

        class _ProxyHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                proxy_hits.append(self.path)
                self.send_response(403)
                self.end_headers()

            def do_POST(self) -> None:
                proxy_hits.append(self.path)
                self.send_response(403)
                self.end_headers()

            def log_message(self, *_args) -> None:
                return

        class _ProviderHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8")
                hdrs = {k.lower(): v for k, v in self.headers.items() if k.lower() in ("content-type", "accept", "user-agent")}
                mock_hits.append({"path": self.path, "body": body, "headers": hdrs})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"response": "ok"}).encode("utf-8"))

            def log_message(self, *_args) -> None:
                return

        psrv = HTTPServer(("127.0.0.1", 0), _ProxyHandler)
        msrv = HTTPServer(("127.0.0.1", 0), _ProviderHandler)
        t1 = threading.Thread(target=psrv.serve_forever, daemon=True)
        t2 = threading.Thread(target=msrv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        proxy_url = f"http://127.0.0.1:{psrv.server_address[1]}"
        provider_url = f"http://127.0.0.1:{msrv.server_address[1]}"
        try:
            with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url}):
                work = Path(td)
                for canary, idx in (("CANARY_ONE_111", 1), ("CANARY_TWO_222", 2)):
                    csv_p = work / f"ds_{idx}.csv"
                    _write_synth_dataset(csv_p, canary, rows=36)
                    with patch.object(socket.socket, "connect", _offline_connect):
                        folder = custom_data.run_custom_study(csv_p, work=work, use_mcp=True)
                    html_txt = (folder / "Results_Private.html").read_text(encoding="utf-8")
                    marker = '<script id="data" type="application/json">'
                    parsed_payload = json.loads(html_txt.split(marker, 1)[1].split("</script>", 1)[0])
                    self.assertEqual(parsed_payload["meta"]["default_lang"], "en")
                    self.assertEqual(parsed_payload["meta"]["workflow"], "custom_labelled")
                    self.assertEqual(len(parsed_payload["rows"]), 24)
                    self.assertFalse((folder / "AegisMCP_Public.html").exists())
                    comp = json.loads((folder / "complete.json").read_text(encoding="utf-8"))
                    self.assertEqual(comp["rows"], 24)
                    self.assertEqual(proxy_hits, [])

                    # Same public help request with single-use grant bypasses HTTP_PROXY and matches identically.
                    ss = privacy.SessionState()
                    ss.begin_transition(privacy.SessionMode.PUBLIC_HELP)
                    ss.complete_transition(privacy.SessionMode.PUBLIC_HELP, private_workspace_active=False)
                    prev = providers.preview_public_request("ollama", provider_url, "llama3", "roc_auc", lang="en")
                    grant = ss.issue_grant(
                        operation="public_help",
                        url=prev["url"],
                        model_id="llama3",
                        body=prev["body_bytes"],
                        timeout_seconds=10,
                    )
                    pol = privacy.NetworkPolicy(
                        mode=privacy.SessionMode.PUBLIC_HELP,
                        private_workspace_active=False,
                        session_gen=ss.generation,
                        grant=grant,
                        require_grant=True,
                        work=work,
                    )
                    providers.ask_public_topic("ollama", provider_url, "llama3", "roc_auc", pol, timeout=10)
                    self.assertNotIn(canary, mock_hits[-1]["body"])
                self.assertEqual(proxy_hits, [])
                self.assertEqual(len(mock_hits), 2)
                self.assertEqual(mock_hits[0], mock_hits[1])
        finally:
            psrv.shutdown()
            msrv.shutdown()
            psrv.server_close()
            msrv.server_close()

    def test_english_preview_generated_without_touching_frozen_preview(self):
        en_prev = ROOT / "docs" / "Preview_EN.html"
        self.assertTrue(en_prev.is_file())
        txt = en_prev.read_text(encoding="utf-8")
        self.assertIn('<html lang="en" dir="ltr">', txt)
        self.assertIn("<title>AegisMCP · Review Lab</title>", txt)
        marker = '<script id="data" type="application/json">'
        parsed = json.loads(txt.split(marker, 1)[1].split("</script>", 1)[0])
        self.assertEqual(parsed["meta"]["default_lang"], "en")
        self.assertTrue(parsed["public"])
        self.assertEqual(len(parsed["rows"]), 48)

    @unittest.skipUnless(sys.platform == "win32", "Windows Credential Manager endpoint binding test")
    def test_credential_endpoint_binding_blocks_changed_origin(self):
        svc = "aegismcp_v121_bind_test"
        try:
            credentials.set_secret(svc, "SYNTH_BOUND_KEY", bound_endpoint="https://api.openai.com/v1")
            self.assertEqual(credentials.get_secret_for_endpoint(svc, "https://api.openai.com/v1/models"), "SYNTH_BOUND_KEY")
            with self.assertRaises(privacy.PrivacyError):
                credentials.get_secret_for_endpoint(svc, "https://evil.example.com/v1/models")
        finally:
            credentials.delete_secret(svc)

    def test_qt_disabled_dispatch_and_mode_transition_locks(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        from aegis_app.window import MainWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            win = MainWindow(work=work)
            try:
                # Default PRIVATE_OFFLINE: Test/Discover/MCP Discover disabled AND blocked in Python!
                self.assertFalse(win.providers_widget.test_btn.isEnabled())
                self.assertFalse(win.providers_widget.discover_btn.isEnabled())
                self.assertFalse(win.mcp_conn_widget.discover_btn.isEnabled())
                win.providers_widget._test_conn()
                win.providers_widget._discover()
                self.assertFalse(win._runner.is_running())

                # Enter PUBLIC_HELP -> private nav locked and sensitive state cleared
                win._on_session_mode_changed(privacy.SessionMode.PUBLIC_HELP)
                self.assertEqual(win._session_state.mode, privacy.SessionMode.PUBLIC_HELP)
                self.assertFalse(bool(win.sidebar.item(0).flags() & win.sidebar.item(0).flags().ItemIsEnabled))
                win._navigate_shortcut(1)
                self.assertEqual(win.sidebar.currentRow(), 6)

                # Return to PRIVATE_OFFLINE -> nav unlocked
                win._on_session_mode_changed(privacy.SessionMode.PRIVATE_OFFLINE)
                self.assertEqual(win._session_state.mode, privacy.SessionMode.PRIVATE_OFFLINE)
                self.assertTrue(bool(win.sidebar.item(0).flags() & win.sidebar.item(0).flags().ItemIsEnabled))
                app.processEvents()
            finally:
                win.close()

    def test_real_worker_pid_and_e2e_cancel_timing(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        from aegis_app.tasks import TaskRunner

        app = QApplication.instance() or QApplication([])
        runner = TaskRunner()
        with tempfile.TemporaryDirectory() as td:
            started = runner.start("demo", work=td, use_mcp=True)
            self.assertTrue(started)
            pids = runner.active_pids()
            self.assertEqual(len(pids), 1)
            pid = next(iter(pids))
            self.assertNotEqual(pid, os.getpid())
            t0 = time.perf_counter()
            runner.cancel()
            ui_cancel_ms = (time.perf_counter() - t0) * 1000.0
            deadline = time.perf_counter() + 8.0
            while runner.is_running() and time.perf_counter() < deadline:
                app.processEvents()
                time.sleep(0.02)
            e2e_cancel_ms = (time.perf_counter() - t0) * 1000.0
            self.assertFalse(runner.is_running())
            self.assertLess(ui_cancel_ms, 50.0)
            self.assertLess(e2e_cancel_ms, 8000.0)
            self.assertEqual(runner.active_pids(), set())
