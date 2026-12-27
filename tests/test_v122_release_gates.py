"""v1.2.2 release-gate regressions covering Sections 1 through 6."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from aegis import (
    credentials,
    custom_data,
    exploratory,
    investigator,
    mcp_client,
    privacy,
    public_help,
)
from aegis.common import ROOT
from aegis_app import i18n


def _write_custom_csv(path: Path, rows: int = 36) -> None:
    lines = ["uid,duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label"]
    for i in range(rows):
        is_pos = i % 2 == 0
        dur = f"{0.15 + (i % 4) * 0.1:.3f}" if is_pos else f"{2.2 + (i % 5) * 0.3:.3f}"
        ob = str(40 + i) if is_pos else str(1400 + i * 20)
        rb = str(10 + i) if is_pos else str(2600 + i * 25)
        op = str(2 + (i % 3)) if is_pos else str(10 + (i % 6))
        rp = str(1) if is_pos else str(14 + (i % 4))
        proto = "tcp" if is_pos else "udp"
        svc = "http" if is_pos else "dns"
        st = "S0" if is_pos else "SF"
        lbl = "Malicious" if is_pos else "Benign"
        lines.append(f"PRIV-{i:04d},{dur},{ob},{rb},{op},{rp},{proto},{svc},{st},{lbl}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class V122ReleaseGateTests(unittest.TestCase):
    def test_section1_public_help_language_switch_never_reloads_private_run(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QApplication

        from aegis_app.window import MainWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            csv_p = work / "priv.csv"
            _write_custom_csv(csv_p, rows=36)
            custom_data.run_custom_study(csv_p, work=work, use_mcp=True)

            win = MainWindow(work=work)
            try:
                self.assertEqual(win.results_model.rowCount(), 24)
                win.data_page.label_col_edit.setText("secret_label")
                win._on_session_mode_changed(privacy.SessionMode.PUBLIC_HELP)
                self.assertEqual(win.results_model.rowCount(), 0)
                self.assertEqual(win.data_page.label_col_edit.text(), "")
                self.assertEqual(win.card_latest.value_label.text(), "—")

                # Retranslate & theme changes while in Public Help must keep private workspace cleared & locked!
                self.assertFalse(hasattr(win, "lang_combo"))
                win._retranslate()
                win.theme_combo.setCurrentIndex(1)
                app.processEvents()
                self.assertEqual(win._session_state.mode, privacy.SessionMode.PUBLIC_HELP)
                self.assertEqual(win.results_model.rowCount(), 0)
                self.assertFalse(bool(win.sidebar.item(0).flags() & Qt.ItemFlag.ItemIsEnabled))
                self.assertFalse(bool(win.sidebar.item(1).flags() & Qt.ItemFlag.ItemIsEnabled))
                self.assertEqual(win.card_latest.value_label.text(), "—")

                # Calling refresh_all() directly must remain a fail-closed no-op!
                win.refresh_all()
                self.assertEqual(win.results_model.rowCount(), 0)
                self.assertFalse(bool(win.sidebar.item(1).flags() & Qt.ItemFlag.ItemIsEnabled))

                # Switch back to Light theme still inside Public Help -> still locked & cleared.
                win.theme_combo.setCurrentIndex(0)
                app.processEvents()
                self.assertEqual(win.results_model.rowCount(), 0)
                self.assertFalse(bool(win.sidebar.item(0).flags() & Qt.ItemFlag.ItemIsEnabled))

                # Only explicit return restores private workspace.
                win._on_session_mode_changed(privacy.SessionMode.PRIVATE_OFFLINE)
                self.assertEqual(win.results_model.rowCount(), 24)
                self.assertTrue(bool(win.sidebar.item(0).flags() & Qt.ItemFlag.ItemIsEnabled))
            finally:
                win.close()

    def test_section2_missing_origin_malformed_url_and_grant_revocation(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            ss = privacy.SessionState()
            ss.begin_transition(privacy.SessionMode.PUBLIC_HELP)
            ss.complete_transition(privacy.SessionMode.PUBLIC_HELP, private_workspace_active=False)
            pol = privacy.NetworkPolicy(mode=privacy.SessionMode.PUBLIC_HELP, private_workspace_active=False, work=work)

            # Missing origin (no implicit default) MUST fail closed.
            with self.assertRaises(privacy.PrivacyError):
                pol.validate_request(url="http://127.0.0.1:11434/api/tags", method="GET", purpose="provider_test", local_only=True)

            # Malformed URL MUST raise PrivacyError without crashing.
            self.assertEqual(privacy.canonical_origin("http://[::1:badport/path"), "")
            with self.assertRaises(privacy.PrivacyError):
                pol.validate_request(
                    url="http://[::1:badport/path",
                    method="GET",
                    purpose="provider_test",
                    local_only=True,
                    origin=privacy.DataOrigin.PUBLIC_SYNTHETIC,
                )

            # Editing/revoking invalidates issued grants immediately.
            grant = ss.issue_grant(operation="provider_test", url="http://127.0.0.1:11434/api/tags")
            ss.revoke_all_grants()
            self.assertIsNone(ss.consume_grant(grant.grant_id))

            # Explain locally cites workflow name & evidence link without LLM.
            exp = public_help.explain_row_locally(
                {"capture": 44, "model": "RF", "variant": "original", "budget": 20, "N": 40, "P": 20, "K": 20, "H": 18, "capacity": 0, "ranking": 2, "precision": 0.9, "recall": 0.9},
                workflow="custom_labelled",
                evidence_ref="local://study.sqlite#evidence/44/original",
            )
            self.assertIn("custom_labelled", exp["text"])
            self.assertIn("Custom Test Split", exp["text"])

    @unittest.skipUnless(sys.platform == "win32", "Windows Credential Manager legacy migration test")
    def test_section2_legacy_unbound_credential_rejected(self):
        svc = "aegismcp_v122_legacy_unbound"
        try:
            credentials.set_secret(svc, "LEGACY_SYNTH_KEY")
            self.assertIsNone(credentials.get_bound_endpoint(svc))
            with self.assertRaises(privacy.PrivacyError):
                credentials.get_secret_for_endpoint(svc, "https://api.openai.com/v1/models")
        finally:
            credentials.delete_secret(svc)

    def test_section3_desktop_mcp_call_end_to_end_and_receipt(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        from aegis_app.window import MainWindow

        seen_methods: list[str] = []

        class _StrictMcp(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = str(req.get("method"))
                seen_methods.append(method)
                if method == "initialize":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Mcp-Session-Id", "s-122")
                    self.end_headers()
                    self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"protocolVersion": mcp_client.MCP_PROTOCOL_VERSION, "capabilities": {}}}).encode("utf-8"))
                elif method == "notifications/initialized":
                    self.send_response(202)
                    self.end_headers()
                elif method == "tools/call":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"content": [{"type": "text", "text": "ok-glossary"}]}}).encode("utf-8"))
                else:
                    self.send_response(400)
                    self.end_headers()

            def log_message(self, *_args) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _StrictMcp)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        app = QApplication.instance() or QApplication([])
        try:
            with tempfile.TemporaryDirectory() as td:
                work = Path(td)
                win = MainWindow(work=work)
                try:
                    win.mcp_conn_widget.name_edit.setText("LocalMock")
                    win.mcp_conn_widget.url_edit.setText(f"http://127.0.0.1:{srv.server_address[1]}/mcp")
                    win.mcp_conn_widget.tools_edit.setText("glossary_lookup")
                    win.mcp_conn_widget._add_conn()
                    win.mcp_conn_widget.table.selectRow(0)
                    win.mcp_conn_widget._toggle_selected()
                    win._on_session_mode_changed(privacy.SessionMode.PUBLIC_HELP)
                    win.mcp_conn_widget.table.selectRow(0)
                    self.assertTrue(win.mcp_conn_widget.call_btn.isEnabled())
                    win.mcp_conn_widget._call_selected_tool(skip_dialog_for_test=True)
                    deadline = time.perf_counter() + 8.0
                    while win._runner.is_running() and time.perf_counter() < deadline:
                        app.processEvents()
                        time.sleep(0.02)
                    self.assertEqual(seen_methods, ["initialize", "notifications/initialized", "tools/call"])
                    receipt_txt = win.privacy_page.receipt_lbl.text()
                    self.assertIn("SUCCEEDED", receipt_txt)
                    self.assertIn("mcp_http", receipt_txt)
                    self.assertIn("ok-glossary", win.privacy_page.remote_box.toPlainText())
                finally:
                    win.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_section5_app_js_proportional_bars_and_english_defaults(self):
        # Verify default investigator language is English and EN selector has no Arabic chars.
        import inspect

        self.assertEqual(inspect.signature(investigator.investigate).parameters["lang"].default, "en")
        self.assertNotIn("ar", i18n.STRINGS)
        self.assertNotIn("lang_ar", i18n.STRINGS["en"])
        for k, v in i18n.STRINGS["en"].items():
            self.assertFalse(any("\u0600" <= ch <= "\u06ff" for ch in v), f"Arabic char leaked in en[{k}]")

        # Verify docs/Preview_EN.html exists in English LTR only (and Preview_AR.html is not in docs/).
        en_txt = (ROOT / "docs" / "Preview_EN.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en" dir="ltr">', en_txt)
        self.assertFalse((ROOT / "docs" / "Preview_AR.html").exists())

        # Execute real renderUnitsBar from ui/app.js via Node.js on P=250, K=20, H=18 -> 230 cap, 2 rank.
        js_src = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
        start = js_src.index("function renderUnitsBar")
        end = js_src.index("function summary()")
        fn_code = js_src[start:end]
        script = (
            "const safe=v=>String(v??'').replace(/[&<>\"']/g,'');"
            + fn_code
            + "\nconst html = renderUnitsBar([[18,'found','Detected'],[230,'limit','Capacity'],[2,'loss','Ranking']]);"
            + "console.log(html);"
        )
        out = subprocess.check_output(["node", "-e", script], text=True, encoding="utf-8").strip()
        self.assertIn('role="img"', out)
        self.assertIn("Detected 18", out)
        self.assertIn("Capacity 230", out)
        self.assertIn("Ranking 2", out)
        self.assertIn("flex:230", out)
        self.assertIn("flex:2", out)
        self.assertNotIn("200", out)

    def test_section6_posthoc_exploratory_exact_reproduction(self):
        res = exploratory.compute_posthoc_comparison(k=20)
        self.assertEqual(res["kind"], "post_hoc_exploratory")
        c44 = res["captures"]["44"]
        self.assertEqual(c44["total_positives"], 26)
        self.assertEqual(c44["unseen_positives"], 16)
        by44 = {r["model"]: (r["hits"], r["unseen_hits"]) for r in c44["rows"]}
        self.assertEqual(by44["MLP"], (19, 14))
        self.assertEqual(by44["Lookup (prior fallback)"], (19, 9))
        self.assertEqual(by44["RF"], (18, 8))
        self.assertEqual(by44["LR"], (14, 4))
        self.assertEqual(by44["Lookup (zero fallback)"], (14, 4))

        c21 = res["captures"]["21"]
        by21 = {r["model"]: r["hits"] for r in c21["rows"]}
        self.assertEqual(by21["LR"], 14)
        self.assertEqual(by21["RF"], 14)
        self.assertEqual(by21["MLP"], 14)
        self.assertEqual(by21["Lookup (prior fallback)"], 14)
