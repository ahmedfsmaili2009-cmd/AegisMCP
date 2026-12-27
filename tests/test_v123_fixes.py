"""Regression and behavioral tests for AegisMCP v1.2.3 fixes."""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from PyQt6.QtCore import QEventLoop, QTimer
from PyQt6.QtWidgets import QApplication, QComboBox, QFileDialog, QMessageBox

from aegis import ingestion as ing
from aegis.demo import run_demo_study
from aegis.privacy import SessionMode
from aegis_app import __version__ as APP_VERSION
from aegis_app.i18n import workflow_scope_label
from aegis_app.settings import save_settings
from aegis_app.setup_dialog import SetupDialog
from aegis_app.theme import AegisTheme
from aegis_app.window import MainWindow

_ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF]")


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if isinstance(app, QApplication):
        return app
    return QApplication([])


def _wait_until(predicate, timeout_s: float = 25.0) -> bool:
    app = _ensure_qapp()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _make_fake_run(work: Path, *, workflow: str = "custom_labelled", rows: list[dict] | None = None, cap: int = 44) -> Path:
    run_id = f"20261226T000000Z-{workflow}"
    sub = {"reference": "runs", "demo": "demo_runs", "custom_labelled": "custom_runs"}[workflow]
    folder = work / "artifacts" / sub / run_id
    folder.mkdir(parents=True, exist_ok=True)
    if rows is None:
        rows = [
            {
                "capture": cap,
                "variant": var,
                "model": m,
                "budget": bud,
                "N": 12,
                "P": 4,
                "K": min(bud, 12),
                "H": 3 if m == "RF" else 2,
                "tp": 3 if m == "RF" else 2,
                "fp": 9 if m == "RF" else 10,
                "tn": 0,
                "fn": 1 if m == "RF" else 2,
                "capacity": 0,
                "ranking": 1 if m == "RF" else 2,
                "tie_low": 2,
                "tie_high": 3,
                "precision": 0.25,
                "recall": 0.75 if m == "RF" else 0.5,
                "f1": 0.375,
                "auc": 0.85 if m == "RF" else 0.72,
                "expected": 1.0,
                "delta_hits": 0,
                "tied": 0,
            }
            for var in ("original", "masked")
            for m in ("LR", "RF", "MLP")
            for bud in (5, 10, 20, 50)
        ]
    meta = {
        "workflow": workflow,
        "origin": "PRIVATE" if workflow == "custom_labelled" else "PUBLIC_SYNTHETIC",
        "default_lang": "en",
        "settings": {"budgets": [5, 10, 20, 50]},
    }
    (folder / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    (folder / "complete.json").write_text(
        json.dumps({"run_id": run_id, "mode": "local", "peak_rss_bytes": 1024 * 1024, "wall_seconds": 0.1, "workflow": workflow}),
        encoding="utf-8",
    )
    (folder / ("Results_Private.html" if workflow == "custom_labelled" else "Results.html")).write_text(
        "<!doctype html><html><body>fixture</body></html>", encoding="utf-8"
    )
    with (folder / "metrics.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    (folder / "roc.json").write_text("{}", encoding="utf-8")
    (folder / "importance.json").write_text("{}", encoding="utf-8")
    (folder / "investigation.json").write_text(json.dumps({"mode": "local", "ref": run_id, "snapshot": rows[0], "calls": [], "delta": 0}), encoding="utf-8")
    (folder / "examples.json").write_text("{}", encoding="utf-8")
    return folder


class _MockProviderServer:
    """Loopback HTTP mock that returns a scripted sequence of (status, body_dict) responses."""

    def __init__(self, responses: list[tuple[int, dict]]) -> None:
        self._responses = list(responses)
        self.requests: list[bytes] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                with parent._lock:
                    parent.requests.append(body)
                    idx = min(len(parent.requests) - 1, len(parent._responses) - 1)
                    status, obj = parent._responses[idx]
                payload = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2)


class TestV123Fixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def test_01_blind_review_freeze_export_and_practice(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            folder = run_demo_study(work=work, use_mcp=False)
            self.assertNotIn("sha256", json.loads((folder / "metadata.json").read_text(encoding="utf-8")))
            self.assertIn("Demo Capture 44", (folder / "Investigation.md").read_text(encoding="utf-8"))
            win = MainWindow(work=work)
            try:
                win.refresh_all(preferred_folder=folder)
                win._load_blind_queue()
                total = win.blind_table.rowCount()
                self.assertGreater(total, 0)
                self.assertFalse(win.blind_reveal_btn.isEnabled())
                self.assertFalse(win._blind_practice_attempt)

                for i in range(total):
                    combo = win.blind_table.cellWidget(i, 5)
                    self.assertIsInstance(combo, QComboBox)
                    combo.setCurrentIndex(1)  # review
                self.assertTrue(win.blind_reveal_btn.isEnabled())

                win._reveal_blind()
                summary_before = win.blind_result_lbl.text()
                self.assertNotIn("Practice", summary_before)
                self.assertFalse(win.blind_reveal_btn.isEnabled())
                self.assertIsNotNone(win._blind_snapshot)

                # All column 5 combos must be disabled after reveal.
                for i in range(total):
                    combo = win.blind_table.cellWidget(i, 5)
                    self.assertFalse(combo.isEnabled())

                # Direct mutation attempts after reveal must be ignored.
                first_eid = str(win._blind_queue["eids"][0])
                win._set_blind_decision(first_eid, "dismiss")
                first_combo = win.blind_table.cellWidget(0, 5)
                first_combo.setCurrentIndex(2)

                out_blind = str(work / "blind_attempt.csv")
                win._export_blind_csv(out_override=out_blind)
                with Path(out_blind).open("r", encoding="utf-8-sig", newline="") as fh:
                    rows_blind = list(csv.DictReader(fh))
                self.assertEqual(len(rows_blind), total)
                self.assertEqual(rows_blind[0]["decision"], "review")
                self.assertEqual(rows_blind[0]["attempt_type"], "blind")
                self.assertEqual(win.blind_result_lbl.text(), summary_before)

                clicked_csv = work / "clicked.csv"
                with mock.patch.object(QFileDialog, "getSaveFileName", return_value=(str(clicked_csv), "")) as save:
                    win.blind_export_btn.click()
                save.assert_called_once()
                self.assertEqual(clicked_csv.read_bytes(), Path(out_blind).read_bytes())

                # Explicit reset starts a separate PRACTICE attempt & hides labels.
                win._clear_blind()
                self.assertIsNone(win._blind_snapshot)
                self.assertTrue(win._blind_practice_attempt)
                self.assertEqual(win.blind_table.item(0, 6).text(), "?")
                for i in range(total):
                    combo = win.blind_table.cellWidget(i, 5)
                    self.assertTrue(combo.isEnabled())
                    combo.setCurrentIndex(2)  # dismiss
                win._reveal_blind()
                self.assertIn("Practice Attempt", win.blind_result_lbl.text())

                out_prac = str(work / "practice_attempt.csv")
                win._export_blind_csv(out_override=out_prac)
                with Path(out_prac).open("r", encoding="utf-8-sig", newline="") as fh:
                    rows_prac = list(csv.DictReader(fh))
                self.assertEqual(rows_prac[0]["decision"], "dismiss")
                self.assertEqual(rows_prac[0]["attempt_type"], "practice")
            finally:
                win.close()

    def test_repeated_evidence_is_scoped_to_the_test_data(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(work=Path(td))
            try:
                win._current_workflow = "demo"
                win._revealed_for_dataset().add("C44-0001")
                win._current_workflow = "reference"
                self.assertNotIn("C44-0001", win._revealed_for_dataset())
                win._current_workflow = "custom_labelled"
                for name, digest, repeated in (("a", "one", False), ("a", "two", False), ("b", "one", True)):
                    win._current_run = {"metadata": {"fingerprints": {"test": {name: digest}}}}
                    seen = win._revealed_for_dataset()
                    self.assertEqual("C44-0001" in seen, repeated)
                    seen.add("C44-0001")
            finally:
                win.close()

    def test_02_privacy_gateway_200_decline_503_and_live_revoke(self) -> None:
        mock_srv = _MockProviderServer(
            [
                (200, {"response": "Synthetic mock answer OK", "prompt_eval_count": 10, "eval_count": 5}),
                (503, {"error": "temporary unavailable"}),
            ]
        )
        mock_srv.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                work = Path(td)
                win = MainWindow(work=work)
                try:
                    # Configure loopback Ollama provider (OFF -> ON explicitly).
                    win._settings.providers["ollama"] = {
                        "provider": "ollama",
                        "enabled": True,
                        "endpoint": mock_srv.endpoint,
                        "model_id": "mock-model",
                        "timeout_seconds": 10,
                        "max_tokens": 128,
                    }
                    save_settings(win._settings, work)
                    win._on_integrations_changed()

                    # Enter PUBLIC_HELP mode.
                    win._on_session_mode_changed(SessionMode.PUBLIC_HELP)
                    self.assertTrue(_wait_until(lambda: win._session_state.mode == SessionMode.PUBLIC_HELP and not win._session_state.transitioning))
                    win.privacy_page.refresh_providers()

                    # 1. Approved HTTP 200.
                    with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                        win.privacy_page._ask_remote_with_approval()
                    self.assertTrue(_wait_until(lambda: not win._runner.is_running()))
                    self.assertIn("Synthetic mock answer OK", win.privacy_page.remote_box.toPlainText())
                    r1 = win.privacy_page.receipt_lbl.text()
                    self.assertIn("decision=SUCCEEDED", r1)
                    self.assertIn("outcome=http_200", r1)
                    self.assertNotIn("bytes=0/0", r1)
                    self.assertEqual(len(mock_srv.requests), 1)

                    # 2. Declined — stale answer MUST clear, receipt MUST become DECLINED, zero new HTTP calls.
                    with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No):
                        win.privacy_page._ask_remote_with_approval()
                    self.assertEqual(win.privacy_page.remote_box.toPlainText(), "")
                    r2 = win.privacy_page.receipt_lbl.text()
                    self.assertIn("decision=DECLINED", r2)
                    self.assertIn("bytes=0/0", r2)
                    self.assertEqual(len(mock_srv.requests), 1)

                    # 3. Approved HTTP 503 — receipt MUST transition to FAILED / http_503.
                    with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                        win.privacy_page._ask_remote_with_approval()
                    self.assertTrue(_wait_until(lambda: not win._runner.is_running()))
                    r3 = win.privacy_page.receipt_lbl.text()
                    self.assertIn("decision=FAILED", r3)
                    self.assertIn("outcome=http_503", r3)
                    self.assertEqual(len(mock_srv.requests), 2)

                    # 4. Settings edit immediately revokes active grants AND cancels running worker.
                    grant = win._session_state.issue_grant(
                        operation="public_help",
                        url=f"{mock_srv.endpoint}/api/generate",
                        model_id="mock-model",
                        body=b"{}",
                        max_uses=1,
                        ttl_seconds=60,
                    )
                    self.assertIsNotNone(win._session_state.snapshot(grant=grant, consume=False)["grant"])
                    with mock.patch.object(win._runner, "is_running", return_value=True), mock.patch.object(win._runner, "cancel") as mock_cancel:
                        win.providers_widget.model_edit.textEdited.emit("other-model")
                        mock_cancel.assert_called_once()
                    self.assertIsNone(win._session_state.snapshot(grant=grant, consume=False)["grant"])
                finally:
                    win.close()
        finally:
            mock_srv.stop()

    def test_03_workflow_labels_effective_k_and_offline_local_import(self) -> None:
        self.assertEqual(workflow_scope_label("custom_labelled", 44, "en"), "Custom Test Split")
        self.assertEqual(workflow_scope_label("custom_labelled", 44, "ar"), "Custom Test Split")
        self.assertEqual(workflow_scope_label("demo", 21, "en"), "Demo Capture 21")
        self.assertEqual(workflow_scope_label("reference", 44, "en"), "Capture 44")

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            custom_folder = _make_fake_run(work, workflow="custom_labelled", cap=44)
            win = MainWindow(work=work)
            try:
                win.refresh_all(preferred_folder=custom_folder)
                self.assertNotIn("Capture 44", win.sel_banner_lbl.text())
                self.assertIn("Custom Test Split", win.sel_banner_lbl.text())
                self.assertNotIn("Capture 44", win.hits_chart._caption)
                self.assertEqual(win.results_model.data(win.results_model.index(0, 0)), "Custom Test Split")
                self.assertEqual(str(win.f_capture.itemData(1)), "44")
                self.assertIn("effective K=12", win.sel_banner_lbl.text())
                self.assertFalse(win.results_posthoc_btn.isEnabled())

                # Verify SetupDialog offline local import: oversized rejected before read, bad hash rejected, good files imported & Overview refreshed 0/4 -> 4/4 without resetting active run.
                bad_file = work / "wrong.log"
                bad_file.write_bytes(b"not-a-valid-iot23-file")
                dlg = SetupDialog(win._runner, work, lang="en", session_state=win._session_state, parent=win)
                res_bad = dlg._import_local_reference(files_override=[str(bad_file)])
                self.assertEqual(res_bad, {"matched": 0, "rejected": 1})
                self.assertFalse(dlg.imported_any)

                with mock.patch.object(QFileDialog, "getOpenFileNames", return_value=([], "")) as choose:
                    dlg.import_local_btn.click()
                choose.assert_called_once()
                self.assertFalse(dlg.imported_any)

                # Oversized file must be rejected using stat().st_size BEFORE reading content.
                big_file = work / "oversized.log"
                big_file.write_bytes(b"x")
                fake_stat = mock.Mock(st_mode=big_file.stat().st_mode, st_size=ing.LIMIT + 10)
                orig_stat = Path.stat
                orig_open = Path.open

                def _stat_side(self_p, *a, **kw):
                    if self_p == big_file:
                        return fake_stat
                    return orig_stat(self_p, *a, **kw)

                def _open_guard(self_p, *a, **kw):
                    if self_p == big_file:
                        raise AssertionError("Oversized file must NOT be opened/read")
                    return orig_open(self_p, *a, **kw)

                with mock.patch.object(Path, "stat", _stat_side), mock.patch.object(Path, "open", _open_guard):
                    res_big = dlg._import_local_reference(files_override=[str(big_file)])
                self.assertEqual(res_big, {"matched": 0, "rejected": 1})

                real_cache = ROOT / "data" / "cache"
                real_logs = [str(real_cache / f"{cid}.log") for cid in (8, 20, 21, 44) if (real_cache / f"{cid}.log").is_file()]
                if len(real_logs) == 4:
                    prev_folder = win._current_folder
                    res_ok = dlg._import_local_reference(files_override=real_logs)
                    self.assertEqual(res_ok, {"matched": 4, "rejected": 0})
                    self.assertTrue(dlg.imported_any)
                    with mock.patch.object(QFileDialog, "getOpenFileNames", return_value=(real_logs, "")) as choose:
                        dlg.import_local_btn.click()
                    choose.assert_called_once()
                    self.assertTrue(all(bar.value() == 100 for bar in dlg._bars.values()))
                    # Simulate post-dialog refresh call from open_setup_dialog().
                    win._refresh_cache_only()
                    self.assertIn("4/4", win.card_cache.value_label.text())
                    self.assertIn("Offline", win.home_primary_btn.text())
                    self.assertEqual(win._current_folder, prev_folder)
                dlg.close()
            finally:
                win.close()

    def test_04_results_usability_qss_and_async_posthoc_no_sklearn(self) -> None:
        theme = AegisTheme()
        for mode in ("light", "dark"):
            qss = theme.build_app_qss(mode)
            self.assertNotIn("border-inline-end", qss)

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            ref_folder = _make_fake_run(work, workflow="reference", cap=44)
            real_cache = ROOT / "data" / "cache"
            if all((real_cache / f"{cid}.log").is_file() for cid in (8, 20, 21, 44)):
                dst_cache = work / "data" / "cache"
                dst_cache.mkdir(parents=True, exist_ok=True)
                for cid in (8, 20, 21, 44):
                    shutil.copy2(real_cache / f"{cid}.log", dst_cache / f"{cid}.log")

            win = MainWindow(work=work)
            try:
                win.refresh_all(preferred_folder=ref_folder)
                win.sidebar.setCurrentRow(1)
                self.assertTrue(win.results_explain_box.isHidden())
                self.assertFalse(win.results_chart_box.isHidden())
                self.assertTrue(win.results_posthoc_btn.isEnabled())

                for w, h in ((1280, 720), (1366, 768)):
                    win.resize(w, h)
                    win.show()
                    self.app.processEvents()
                    row_h = max(24, win.results_table.rowHeight(0))
                    vp_h = win.results_table.viewport().height()
                    self.assertGreaterEqual(vp_h, row_h * 3, f"Expected >=3 rows at {w}x{h}, got vp_h={vp_h}, row_h={row_h}")

                # Collapsible toggles work.
                win._toggle_results_chart()
                self.assertFalse(win.results_chart_box.isVisible())
                win._toggle_results_chart()
                self.assertTrue(win.results_chart_box.isVisible())

                # Stale posthoc completion must be discarded cleanly.
                win._posthoc_active_gen = 99
                win._on_task_done("posthoc", {"gen": 1, "budget_k": 20, "train_prior_fallback": 0.5, "captures": {}, "disclaimer": "stale"})
                self.assertNotIn("stale", win.results_explain_box.toPlainText())

                # Real async posthoc in spawned worker keeps GUI sklearn-free.
                if all((work / "data" / "cache" / f"{cid}.log").is_file() for cid in (8, 20, 21, 44)):
                    ticks = {"n": 0}
                    timer = QTimer()
                    timer.setInterval(20)
                    timer.timeout.connect(lambda: ticks.__setitem__("n", ticks["n"] + 1))
                    timer.start()
                    try:
                        win._show_posthoc_comparison()
                        self.assertTrue(win.results_explain_box.isVisible())
                        self.assertTrue(_wait_until(lambda: not win._runner.is_running(), timeout_s=30.0))
                    finally:
                        timer.stop()
                    self.assertIn("POST-HOC EXPLORATORY", win.results_explain_box.toPlainText())
                    self.assertIn("Capture 44", win.results_explain_box.toPlainText())
                    self.assertGreater(ticks["n"], 0)
            finally:
                win.close()

        # Verify in a fresh GUI process that MainWindow + async posthoc NEVER imports sklearn into GUI.
        import subprocess

        probe = (
            "import os, sys, time; os.environ['QT_QPA_PLATFORM']='offscreen'; "
            "from pathlib import Path; sys.path.insert(0, 'src'); "
            "from PyQt6.QtWidgets import QApplication; "
            "from aegis_app.window import MainWindow; "
            "app = QApplication([]); w = MainWindow(); "
            "assert 'sklearn' not in sys.modules, 'sklearn loaded on GUI startup'; "
            "w._current_workflow='reference'; w._show_posthoc_comparison(); "
            "t0=time.monotonic(); "
            "\nwhile w._runner.is_running() and time.monotonic()-t0<25: app.processEvents(); time.sleep(0.02)\n"
            "assert 'sklearn' not in sys.modules, 'sklearn loaded during async posthoc'; "
            "w.close(); print('CLEAN_GUI_NO_SKLEARN')"
        )
        proc = subprocess.run([sys.executable, "-c", probe], check=False, cwd=str(ROOT), capture_output=True, text=True, timeout=40)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("CLEAN_GUI_NO_SKLEARN", proc.stdout)

    def test_05_localization_and_html_language_button(self) -> None:
        self.assertEqual(APP_VERSION, "1.3.2")
        idx_html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en" dir="ltr">', idx_html)
        self.assertNotIn('id="language"', idx_html)
        self.assertIsNone(_ARABIC_RE.search(idx_html))

        app_js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIsNone(_ARABIC_RE.search(app_js))
        self.assertNotIn("dir=\"rtl\"", app_js)
        self.assertIn("1.3.2", app_js)

        en_prev = (ROOT / "docs" / "Preview_EN.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en" dir="ltr">', en_prev)
        self.assertNotIn('id="language"', en_prev)
        self.assertIsNone(_ARABIC_RE.search(en_prev))
        self.assertIn("<noscript>Enable local JavaScript to view this offline report.</noscript>", en_prev)
        self.assertFalse((ROOT / "docs" / "Preview_AR.html").exists())

        theme_src = (ROOT / "src" / "aegis_app" / "theme.py").read_text(encoding="utf-8")
        self.assertNotIn("border-inline-end", theme_src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
