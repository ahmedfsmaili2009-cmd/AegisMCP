"""Tests for AegisMCP v1.3.0 local behavior visibility, reliability, and public checklists."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import pandas as pd
import psutil

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from PyQt6.QtCore import QEventLoop
from PyQt6.QtWidgets import QApplication, QMessageBox

from aegis.behavior import (
    COMPLETENESS_NOTE,
    LiveFileState,
    SessionAliasMap,
    analyze_behavior_events,
    analyze_behavior_sources,
    build_paired_timing_fixtures,
    ensure_no_raw_ip,
    how_to_get_logs_guide,
    parse_zeek_lines,
    sample_zeek_conn_log,
)
from aegis.checklists import (
    MAX_CHECKLIST_OUTPUT_TOKENS,
    OFFLINE_DEFAULT_CHECKLISTS,
    active_checklist_for_category,
    compare_checklist_against_offline,
    load_cached_checklists,
    reset_cached_checklists,
    save_cached_checklists,
    validate_checklist_response,
)
from aegis.demo import build_demo_dataset
from aegis.features import XCOLS
from aegis.models import NAMES, fit, training
from aegis.privacy import SessionMode
from aegis.providers import preview_checklist_exercise
from aegis_app import __version__ as APP_VERSION
from aegis_app.settings import save_settings
from aegis_app.window import MainWindow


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


def _zeek_to_xcols_df(text: str) -> pd.DataFrame:
    fields: list[str] = []
    rows: list[dict[str, object]] = []
    for ln in text.splitlines():
        if ln.startswith("#fields"):
            fields = ln.split("\t")[1:]
        elif ln and not ln.startswith("#"):
            parts = ln.split("\t")
            row = dict(zip(fields, parts, strict=False))
            rows.append(
                {
                    "duration": float(row["duration"]),
                    "orig_bytes": float(row["orig_bytes"]),
                    "resp_bytes": float(row["resp_bytes"]),
                    "orig_pkts": float(row["orig_pkts"]),
                    "resp_pkts": float(row["resp_pkts"]),
                    "proto": row["proto"],
                    "service": row["service"],
                    "conn_state": row["conn_state"],
                }
            )
    return pd.DataFrame(rows, columns=XCOLS)


class _MockChecklistServer:
    def __init__(self, responses: list[tuple[int, dict]]) -> None:
        self._responses = list(responses)
        self.bodies: list[dict] = []
        self._lock = threading.Lock()
        parent = self

        class _H(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                raw = json.loads(self.rfile.read(n).decode("utf-8"))
                with parent._lock:
                    parent.bodies.append(raw)
                    idx = min(len(parent.bodies) - 1, len(parent._responses) - 1)
                    st, obj = parent._responses[idx]
                payload = json.dumps(obj).encode("utf-8")
                self.send_response(st)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        self.server = HTTPServer(("127.0.0.1", 0), _H)
        self.endpoint = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2)


class TestV130BehaviorAndHelp(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def test_01_paired_12_event_660s_equal_frozen_scores_diff_regularity(self) -> None:
        self.assertEqual(APP_VERSION, "1.3.2")
        reg_text, irr_text = build_paired_timing_fixtures()
        a1, a2 = SessionAliasMap(), SessionAliasMap()
        ev_reg, ps_reg = parse_zeek_lines(reg_text.splitlines(), a1)
        ev_irr, ps_irr = parse_zeek_lines(irr_text.splitlines(), a2)
        self.assertEqual(len(ev_reg), 12)
        self.assertEqual(len(ev_irr), 12)

        # Verify exact gap sums = 660 s.
        self.assertAlmostEqual((ev_reg[-1].ts or 0) - (ev_reg[0].ts or 0), 660.0, places=2)
        self.assertAlmostEqual((ev_irr[-1].ts or 0) - (ev_irr[0].ts or 0), 660.0, places=2)

        # Identical 8 original features -> EXACT EQUAL frozen LR/RF/MLP scores.
        df_reg = _zeek_to_xcols_df(reg_text)
        df_irr = _zeek_to_xcols_df(irr_text)
        pd.testing.assert_frame_equal(df_reg, df_irr)
        demo = build_demo_dataset()
        train_df, train_y = training(demo)
        models, _info = fit(train_df, train_y)
        for model_name in NAMES:
            s_reg = models[model_name].predict_proba(df_reg[XCOLS])[:, 1]
            s_irr = models[model_name].predict_proba(df_irr[XCOLS])[:, 1]
            self.assertEqual(list(s_reg), list(s_irr), f"Frozen {model_name} scores differed!")

        # Different measured timing regularity & zero raw IPs leaked.
        res_reg = analyze_behavior_events(ev_reg, source_mode="Replay", parse_stats=ps_reg)
        res_irr = analyze_behavior_events(ev_irr, source_mode="Replay", parse_stats=ps_irr)
        f_reg = res_reg["findings"][0]
        f_irr = res_irr["findings"][0]
        self.assertEqual(f_reg["gap_cv"], 0.0)
        self.assertEqual(f_reg["regularity"], 1.0)
        self.assertGreater(f_irr["gap_cv"], 0.3)
        self.assertLess(f_irr["regularity"], f_reg["regularity"])
        self.assertIn("heartbeat", " ".join(f_reg["plausible_benign_reasons"]).lower())
        self.assertFalse(f_reg["auto_block"])
        self.assertTrue(f_reg["requires_corroboration"])
        self.assertEqual(res_reg["completeness_note"], COMPLETENESS_NOTE)
        self.assertTrue(ensure_no_raw_ip(json.dumps(res_reg), ["192.0.2.10", "198.51.100.20"]))
        self.assertTrue(ensure_no_raw_ip(json.dumps(res_irr), ["192.0.2.10", "198.51.100.20"]))

    def test_02_reliability_unavailable_rotation_loss_and_clocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            # 1. 8-column-only input (no ts/orig_h/resp_h) -> unavailable (never low-risk).
            eight_col = work / "eight.tsv"
            eight_col.write_text(
                "#fields\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\tproto\tservice\tconn_state\n"
                "0.2\t100\t200\t2\t2\ttcp\thttp\tSF\n",
                encoding="utf-8",
            )
            r8 = analyze_behavior_sources(eight_col, source_mode="Static")
            self.assertEqual(r8["timing_check"], "unavailable")
            self.assertEqual(r8["unseen_peer_check"], "unavailable")
            self.assertEqual(r8["behavior_priority"], "unavailable")
            self.assertEqual(r8["evidence_quality"], "insufficient")

            # 2. Live File partial line, duplicate, out-of-order, and rotation.
            live = work / "conn.log"
            hdr = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes\n"
            line1 = "1766750060.0\tU1\t192.0.2.10\t50001\t198.51.100.20\t443\ttcp\tssl\t100\t200\n"
            line2 = "1766750000.0\tU2\t192.0.2.10\t50002\t198.51.100.20\t443\ttcp\tssl\t100\t200\n"
            partial = "1766750120.0\tU3\t192.0.2.10\t50003"
            live.write_text(hdr + line1 + line1 + line2 + partial, encoding="utf-8")
            state = LiveFileState()
            rl1 = analyze_behavior_sources(live, source_mode="Live File", live_state=state)
            self.assertEqual(rl1["sensor_health"]["duplicate_records"], 1)
            self.assertEqual(rl1["sensor_health"]["out_of_order_records"], 1)
            self.assertEqual(rl1["sensor_health"]["partial_lines"], 1)
            # Rotate file (smaller file, new content).
            live.write_text(hdr + "1766750200.0\tU4\t192.0.2.10\t50004\t198.51.100.30\t53\tudp\tdns\t40\t80\n", encoding="utf-8")
            rl2 = analyze_behavior_sources(live, source_mode="Live File", live_state=state)
            self.assertTrue(rl2["sensor_health"]["rotation_detected"])
            self.assertEqual(rl2["evidence_quality"], "degraded")

            # 3. Dropped telemetry via capture_loss.log.
            reg_text, _ = build_paired_timing_fixtures()
            conn = work / "reg_conn.log"
            conn.write_text(reg_text, encoding="utf-8")
            closs = work / "capture_loss.log"
            closs.write_text(
                "#fields\tts\tts_delta\tpeer\tgaps\tacks\tpercent_lost\n"
                "1766750100.0\t60.0\tgp\t15\t100\t15.0\n",
                encoding="utf-8",
            )
            rloss = analyze_behavior_sources(conn, source_mode="Static", secondary_path=closs)
            self.assertEqual(rloss["corroboration"]["status"], "degraded_capture_loss")
            self.assertEqual(rloss["evidence_quality"], "degraded")
            self.assertIn("NAT", rloss["corroboration"]["alternate_explanations"])

            # 4. Firewall export: mismatched clock & mismatched vantage -> unavailable; matching -> overlapping_coverage.
            fw_bad = work / "fw_mismatch.csv"
            fw_bad.write_text("ts,src_ip,dst_ip,dst_port,proto,vantage\n1700000000.0,192.0.2.10,198.51.100.20,443,tcp,lan_sensor\n", encoding="utf-8")
            rfw1 = analyze_behavior_sources(conn, source_mode="Static", secondary_path=fw_bad, secondary_kind="firewall")
            self.assertEqual(rfw1["corroboration"]["status"], "unavailable")
            self.assertEqual(rfw1["corroboration"]["reason"], "no_time_overlap_or_clock_mismatch")

            fw_vant = work / "fw_vantage.csv"
            fw_vant.write_text("ts,src_ip,dst_ip,dst_port,proto,vantage\n1766750100.0,192.0.2.10,198.51.100.20,443,tcp,dmz_sensor\n", encoding="utf-8")
            rfw2 = analyze_behavior_sources(conn, source_mode="Static", secondary_path=fw_vant, secondary_kind="firewall")
            self.assertEqual(rfw2["corroboration"]["status"], "unavailable")
            self.assertEqual(rfw2["corroboration"]["reason"], "incompatible_vantage_point")

            fw_ok = work / "fw_ok.csv"
            fw_ok.write_text("ts,src_ip,dst_ip,dst_port,proto,vantage\n1766750100.0,192.0.2.10,198.51.100.20,443,tcp,lan_sensor\n", encoding="utf-8")
            rfw3 = analyze_behavior_sources(conn, source_mode="Static", secondary_path=fw_ok, secondary_kind="firewall")
            self.assertEqual(rfw3["corroboration"]["status"], "overlapping_coverage")

            # 5. Missing timestamps -> never low-risk.
            nots = work / "nots.log"
            nots.write_text(
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes\n"
                "-\tU1\t192.0.2.10\t50001\t198.51.100.20\t443\ttcp\tssl\t100\t200\n",
                encoding="utf-8",
            )
            rnt = analyze_behavior_sources(nots, source_mode="Static")
            self.assertEqual(rnt["evidence_quality"], "insufficient")
            self.assertEqual(rnt["behavior_priority"], "unavailable")

    def test_03_public_checklist_validation_cache_and_equivalence(self) -> None:
        valid_obj = {
            "periodic_recurrence": ["chk_check_heartbeat", "chk_verify_process"],
            "unseen_peer": ["chk_peer_ownership", "chk_confirm_dns"],
            "outbound_volume": ["chk_verify_backup", "chk_corroborate_fw"],
            "telemetry_degradation": ["chk_check_loss", "chk_verify_clock"],
        }
        got = validate_checklist_response(json.dumps(valid_obj))
        self.assertEqual(got, valid_obj)

        bad_cases = [
            "Here is JSON: " + json.dumps(valid_obj),
            json.dumps({**valid_obj, "extra": ["chk_verify_process"]}),
            json.dumps({**valid_obj, "unseen_peer": ["chk_unknown"]}),
            json.dumps({**valid_obj, "unseen_peer": ["chk_peer_ownership", "chk_peer_ownership"]}),
            json.dumps({**valid_obj, "unseen_peer": []}),
            json.dumps({**valid_obj, "unseen_peer": ["chk_peer_ownership", "chk_confirm_dns", "chk_verify_process", "chk_check_loss", "chk_verify_clock"]}),
            json.dumps(valid_obj).replace("chk_verify_process", "https://evil.example"),
            "```json\n" + json.dumps(valid_obj) + "\n```",
        ]
        for bad in bad_cases:
            with self.assertRaises(ValueError):
                validate_checklist_response(bad)

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            self.assertIsNone(load_cached_checklists(work))
            saved = save_cached_checklists(work, provider_id="ollama", model_id="m1", checklists=valid_obj)
            self.assertIsNotNone(load_cached_checklists(work))
            ids, src = active_checklist_for_category("unseen_peer", work)
            self.assertEqual(ids, valid_obj["unseen_peer"])
            self.assertIn("cached_public:ollama/m1", src)
            cmp_info = compare_checklist_against_offline(saved)
            self.assertTrue(cmp_info["has_cache"])
            reset_cached_checklists(work)
            self.assertIsNone(load_cached_checklists(work))
            ids_off, src_off = active_checklist_for_category("unseen_peer", work)
            self.assertEqual(ids_off, OFFLINE_DEFAULT_CHECKLISTS["unseen_peer"])
            self.assertEqual(src_off, "offline_builtin")

        # Equivalent fixed public payload regardless of any private inputs.
        p1 = preview_checklist_exercise("ollama", "http://127.0.0.1:11434", "mock-m", lang="en")
        p2 = preview_checklist_exercise("ollama", "http://127.0.0.1:11434", "mock-m", lang="en")
        self.assertEqual(p1["body_bytes"], p2["body_bytes"])
        self.assertEqual(p1["max_tokens"], MAX_CHECKLIST_OUTPUT_TOKENS)
        self.assertEqual(MAX_CHECKLIST_OUTPUT_TOKENS, 200)

    def test_04_qt_clicks_checklist_refresh_reject_and_offline_behavior(self) -> None:
        valid_json = json.dumps(
            {
                "periodic_recurrence": ["chk_check_heartbeat"],
                "unseen_peer": ["chk_peer_ownership"],
                "outbound_volume": ["chk_verify_backup"],
                "telemetry_degradation": ["chk_check_loss"],
            }
        )
        srv = _MockChecklistServer(
            [
                (200, {"response": valid_json}),
                (200, {"response": json.dumps({"bad": "https://evil.example"})}),
            ]
        )
        srv.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                work = Path(td)
                win = MainWindow(work=work)
                try:
                    # Guide & sample validity.
                    self.assertIn("zeek -r", how_to_get_logs_guide("en"))
                    self.assertIn("#fields", sample_zeek_conn_log())

                    # Real Qt click on Behavior Replay in PRIVATE_OFFLINE (zero network).
                    win.sidebar.setCurrentRow(5)
                    win.data_page.tabs.setCurrentIndex(2)
                    idx = win.data_page.beh_mode_combo.findData("Replay")
                    win.data_page.beh_mode_combo.setCurrentIndex(idx)
                    win.data_page.beh_run_btn.click()
                    self.assertTrue(_wait_until(lambda: not win._runner.is_running()))
                    self.assertGreater(win.data_page.beh_timeline.rowCount(), 0)
                    self.assertTrue(ensure_no_raw_ip(win.data_page.beh_detail_box.toPlainText(), ["192.0.2.10", "198.51.100.20"]))
                    self.assertEqual(len(srv.bodies), 0)

                    # Configure loopback provider and enter PUBLIC_HELP.
                    win._settings.providers["ollama"] = {
                        "provider": "ollama",
                        "enabled": True,
                        "endpoint": srv.endpoint,
                        "model_id": "mock-m",
                        "timeout_seconds": 10,
                        "max_tokens": 200,
                    }
                    save_settings(win._settings, work)
                    win._on_integrations_changed()
                    win._on_session_mode_changed(SessionMode.PUBLIC_HELP)
                    self.assertTrue(_wait_until(lambda: win._session_state.mode == SessionMode.PUBLIC_HELP and not win._session_state.transitioning))
                    win.privacy_page.refresh_providers()

                    # Valid refresh -> SUCCEEDED & cached.
                    with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                        win.privacy_page.refresh_chk_btn.click()
                    self.assertTrue(_wait_until(lambda: not win._runner.is_running()))
                    self.assertEqual(len(srv.bodies), 1)
                    self.assertEqual(srv.bodies[0]["options"]["num_predict"], 200)
                    self.assertIn("VALIDATED PUBLIC CHECKLIST CACHE", win.privacy_page.remote_box.toPlainText())
                    self.assertIsNotNone(load_cached_checklists(work))

                    # Invalid model output (URL + bad keys) -> REJECTED_SCHEMA.
                    with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                        win.privacy_page.refresh_chk_btn.click()
                    self.assertTrue(_wait_until(lambda: not win._runner.is_running()))
                    self.assertEqual(len(srv.bodies), 2)
                    self.assertIn("REJECTED_SCHEMA", win.privacy_page.receipt_lbl.text())

                    # Manual reset clears cache.
                    win.privacy_page.reset_chk_btn.click()
                    self.assertIsNone(load_cached_checklists(work))
                finally:
                    win.close()
        finally:
            srv.stop()

    def test_05_cpu_throughput_and_memory(self) -> None:
        header = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes\n"
        base = 1766750000.0
        lines = [header.strip()]
        for i in range(2000):
            lines.append(f"{base + i * 5:.1f}\tUP{i:05d}\t192.0.2.{(i % 20) + 1}\t{40000 + (i % 1000)}\t198.51.100.{(i % 50) + 1}\t443\ttcp\tssl\t{200 + (i % 500)}\t400")
        t0 = time.perf_counter()
        events, pstats = parse_zeek_lines(lines, SessionAliasMap())
        res = analyze_behavior_events(events, source_mode="Static", parse_stats=pstats)
        parse_plus_analyze_s = max(1e-6, time.perf_counter() - t0)
        parse_plus_analyze_eps = len(events) / parse_plus_analyze_s
        analysis_only_s = max(1e-6, float(res["analysis_only_seconds"]))
        analysis_only_eps = float(res["analysis_only_events_per_sec"])
        rss_mb = psutil.Process().memory_info().rss / (1024 * 1024)
        self.assertEqual(len(events), 2000)
        self.assertGreater(parse_plus_analyze_eps, 200.0)
        self.assertGreater(analysis_only_eps, 200.0)
        self.assertAlmostEqual(
            analysis_only_eps,
            len(events) / analysis_only_s,
            delta=max(100.0, analysis_only_eps * 0.05),
        )
        self.assertTrue(ensure_no_raw_ip(json.dumps(res), ["192.0.2.1", "198.51.100.1"]))
        print(
            f"BEHAVIOR_PERF: events=2000 "
            f"parse_plus_analyze_s={parse_plus_analyze_s:.4f} parse_plus_analyze_eps={parse_plus_analyze_eps:.1f} "
            f"analysis_only_s={analysis_only_s:.4f} analysis_only_eps={analysis_only_eps:.1f} "
            f"rss_mb={rss_mb:.1f}"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
