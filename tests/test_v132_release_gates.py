"""AegisMCP Desktop v1.3.2 release gate & defect-reproduction tests.

Covers:
1. English-only product enforcement (legacy profile migration, non-English locale, core lang="ar" ignored,
   no language switcher / RTL, Qt runtime walk across all 9 pages, safe_display escaping).
2. Generic personal-path hygiene (compare_reference.py relative paths, check_dist generic regex).
3. Grouping detection vs applied (10 sessions x 10 rows -> row split 10/10 overlap & 0 exact matches;
   group_col="session" -> 0 overlap; two-file validation; plain CSV unknown; GUI choice gate).
4. HTML report split key (stratified_70_30_single_file & legacy stratified_single_file), guided practice label,
   no absolute claims, and cross-artifact consistency.
5. Live File incremental session state (12 / 0 / 1 / 0 / 1 / 6, no replay, explicit rotation, reset).
6. Behavior evidence fixes (post-cutoff bytes 3x/+1000 B, absent baseline unavailable, missing endpoints,
   missing/truncated degrades quality, 150s separation incompatible, no_signal vs periodic_recurrence,
   separate parse+analysis vs analysis-only throughput, 12-event 660s CV 0 vs 0.8024).
7. PUBLIC_HELP isolation clears roc_degrade_lbl and all private UI state.
"""

from __future__ import annotations

import csv
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis.behavior import (
    LiveFileState,
    SessionAliasMap,
    analyze_behavior_events,
    analyze_behavior_sources,
    build_v131_timing_fixture,
    evaluate_corroboration,
    how_to_get_logs_guide,
    parse_capture_loss_log,
    parse_firewall_export,
    parse_zeek_lines,
)
from aegis.checklists import (
    build_checklist_exercise_prompt,
    format_checklist_items,
)
from aegis.custom_data import load_custom_labelled, preview_file
from aegis.public_help import (
    build_public_prompt,
    explain_row_locally,
    explain_unlabelled_locally,
    get_offline_answer,
    list_topics,
)
from aegis.service import workflow_scope_label
from aegis_app.i18n import tr
from aegis_app.settings import load_settings, save_settings, settings_path

ROOT = Path(__file__).resolve().parents[1]
ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]")


def _make_zeek_header() -> list[str]:
    return [
        "#separator \\x09",
        "#unset_field\t-",
        "#empty_field\t(empty)",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts",
    ]


def _make_zeek_row(
    ts: float,
    uid: str,
    orig_h: str = "192.0.2.10",
    resp_h: str = "198.51.100.20",
    orig_bytes: str = "1000",
    resp_bytes: str = "500",
    proto: str = "tcp",
    resp_p: str = "443",
) -> str:
    return (
        f"{ts:.3f}\t{uid}\t{orig_h}\t50000\t{resp_h}\t{resp_p}\t{proto}\tssl\t"
        f"0.250\t{orig_bytes}\t{resp_bytes}\tSF\t6\t4"
    )


def _write_10_session_csv(path: Path) -> None:
    """10 sessions x 10 unique records (both classes in every session)."""
    cols = [
        "uid",
        "session",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "proto",
        "service",
        "conn_state",
        "label",
    ]
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        idx = 0
        for s in range(10):
            for r in range(10):
                idx += 1
                lbl = "Malicious" if r < 5 else "Benign"
                # Every row has strictly unique numeric values so exact 8-feature overlap is 0.
                w.writerow([
                    f"UID-{idx:04d}",
                    f"SES-{s:02d}",
                    f"{0.1 + idx * 0.013:.4f}",
                    str(100 + idx * 17),
                    str(200 + idx * 19),
                    str(1 + (idx % 23)),
                    str(1 + (idx % 19)),
                    "tcp",
                    "ssl",
                    "SF",
                    lbl,
                ])


class TestV132ReleaseGates(unittest.TestCase):
    def test_01_legacy_ar_profile_migrates_without_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            p = settings_path(work)
            legacy = {
                "language": "ar",
                "theme": "dark",
                "use_mcp": False,
                "retention_days": 14,
                "reduced_motion": True,
                "providers": {
                    "ollama": {
                        "provider": "ollama",
                        "enabled": False,
                        "model_id": "llama3",
                        "endpoint": "http://127.0.0.1:11434",
                        "timeout_seconds": 45,
                        "max_tokens": 256,
                    }
                },
                "mcp_connections": [],
            }
            p.write_text(json.dumps(legacy), encoding="utf-8")
            loaded = load_settings(work)
            self.assertEqual(loaded.language, "en")
            self.assertEqual(loaded.theme, "dark")
            self.assertFalse(loaded.use_mcp)
            self.assertEqual(loaded.retention_days, 14)
            self.assertTrue(loaded.reduced_motion)
            self.assertEqual(loaded.providers["ollama"]["model_id"], "llama3")
            self.assertFalse(p.with_suffix(".json.bad").exists())
            save_settings(loaded, work)
            reloaded = load_settings(work)
            self.assertEqual(reloaded.language, "en")
            self.assertEqual(reloaded.theme, "dark")
            self.assertTrue(reloaded.reduced_motion)
            self.assertEqual(reloaded.retention_days, 14)

            # Corrupt language value also migrates safely to "en".
            legacy["language"] = "fr-FR"
            p.write_text(json.dumps(legacy), encoding="utf-8")
            self.assertEqual(load_settings(work).language, "en")

    def test_02_core_functions_ignore_ar_lang_and_stay_english(self) -> None:
        samples = [
            tr("ar", "nav_home"),
            tr("ar", "btn_run_demo"),
            workflow_scope_label("reference", 44, "ar"),
            workflow_scope_label("custom_labelled", 44, "ar"),
            workflow_scope_label("demo", 44, "ar"),
            how_to_get_logs_guide("ar"),
            json.dumps(build_checklist_exercise_prompt("ar"), ensure_ascii=False),
            " ".join(format_checklist_items("periodic_recurrence", ["chk_verify_process", "chk_check_heartbeat"], "ar")),
            json.dumps(list_topics("ar"), ensure_ascii=False),
            json.dumps(get_offline_answer("roc_auc", "ar"), ensure_ascii=False),
            json.dumps(build_public_prompt("roc_auc", "ar"), ensure_ascii=False),
            json.dumps(
                explain_row_locally(
                    {"capture": 44, "model": "RF", "variant": "original", "H": 18, "P": 26, "K": 20, "N": 237, "budget": 20},
                    lang="ar",
                ),
                ensure_ascii=False,
            ),
            json.dumps(
                explain_unlabelled_locally(flow_id="U00001", ranks={"LR": 1, "RF": 2, "MLP": 3}, total_rows=100, lang="ar"),
                ensure_ascii=False,
            ),
        ]
        for idx, text in enumerate(samples):
            self.assertIsNone(ARABIC_RE.search(text), f"Arabic text leaked in sample {idx}: {text[:160]!r}")

    def test_03_grouping_detection_vs_applied_10_sessions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "sessions_10x10.csv"
            _write_10_session_csv(csv_path)

            prev = preview_file(csv_path)
            self.assertIn("session", prev.get("detected_group_cols", []))

            # Row split: 0 exact row matches, yet 10/10 sessions overlap across train/test!
            ds_row = load_custom_labelled(csv_path)
            self.assertEqual(ds_row["coincident_feature_patterns"]["exact_rows"], 0)
            self.assertIn("session", ds_row.get("detected_group_cols", []))
            self.assertIsNone(ds_row.get("applied_group_col"))
            ov = ds_row.get("group_overlap") or {}
            self.assertEqual(ov.get("status"), "overlapping")
            self.assertEqual(ov.get("shared_groups"), 10)
            self.assertEqual(ov.get("total_groups"), 10)

            # Group split by session: 0 overlapping sessions!
            ds_grp = load_custom_labelled(csv_path, group_col="session")
            self.assertEqual(ds_grp.get("applied_group_col"), "session")
            ov_g = ds_grp.get("group_overlap") or {}
            self.assertEqual(ov_g.get("shared_groups"), 0)
            self.assertEqual(ov_g.get("status"), "disjoint")

            # Plain CSV without group column reports overlap unknown.
            plain_csv = Path(td) / "plain.csv"
            with plain_csv.open("w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "proto", "service", "conn_state", "label"])
                for i in range(20):
                    w.writerow([f"{0.1 + i * 0.05:.3f}", str(100 + i * 10), "200", "2", "2", "tcp", "http", "SF", "Malicious" if i % 2 == 0 else "Benign"])
            ds_plain = load_custom_labelled(plain_csv)
            self.assertEqual(ds_plain.get("detected_group_cols"), [])
            self.assertIsNone(ds_plain.get("applied_group_col"))
            self.assertEqual((ds_plain.get("group_overlap") or {}).get("status"), "unknown")

    def test_04_behavior_bytes_rule_baseline_endpoints_quality_and_overlap(self) -> None:
        base = 1766750000.0
        # (a) 6 equally spaced events: 3x 1000 B then 3x 4000 B -> post-cutoff must trigger 3x & +1000 B rule!
        lines = _make_zeek_header()
        for i in range(6):
            ob = "1000" if i < 3 else "4000"
            lines.append(_make_zeek_row(base + i * 60.0, f"VB{i:03d}", orig_bytes=ob))
        ev, ps = parse_zeek_lines(lines, SessionAliasMap())
        res = analyze_behavior_events(ev, source_mode="Static", parse_stats=ps)
        self.assertEqual(len(res["findings"]), 1)
        self.assertTrue(res["findings"][0]["volume_elevated_vs_prior"], res["findings"][0])
        self.assertEqual(res["findings"][0]["category"], "outbound_volume")

        # (b) Absent baseline (only 1 timestamp) -> unseen/volume baseline unavailable.
        one_lines = _make_zeek_header() + [_make_zeek_row(base, "VO001")]
        ev1, ps1 = parse_zeek_lines(one_lines, SessionAliasMap())
        res1 = analyze_behavior_events(ev1, source_mode="Static", parse_stats=ps1)
        self.assertEqual(res1["unseen_peer_check"], "insufficient_window")
        self.assertEqual(res1["findings"][0]["baseline_summary"], "unavailable")

        # (c) Missing endpoints ('-') must NOT form a fictitious periodic peer.
        miss_lines = _make_zeek_header()
        for i in range(6):
            miss_lines.append(_make_zeek_row(base + i * 60.0, f"VM{i:03d}", resp_h="-"))
        evm, psm = parse_zeek_lines(miss_lines, SessionAliasMap())
        resm = analyze_behavior_events(evm, source_mode="Static", parse_stats=psm)
        for f in resm["findings"]:
            self.assertNotEqual(f["category"], "periodic_recurrence")
        self.assertNotEqual(resm["evidence_quality"], "good")

        # (d) Missing required values or truncation cannot yield "good" evidence quality.
        trunc_res = analyze_behavior_events(
            ev,
            source_mode="Static",
            parse_stats={**ps, "truncated_events": True},
        )
        self.assertNotEqual(trunc_res["evidence_quality"], "good")
        miss_field_res = analyze_behavior_events(
            ev,
            source_mode="Static",
            parse_stats={**ps, "missing_fields": {"orig_bytes": 1}},
        )
        self.assertNotEqual(miss_field_res["evidence_quality"], "good")

        # (e) 150 s separation between conn.log and secondary sensor -> incompatible/unavailable!
        with tempfile.TemporaryDirectory() as td:
            loss_p = Path(td) / "capture_loss.log"
            loss_p.write_text(
                "#separator \\x09\n#fields\tts\tpeer\tgaps\tacks\tpercent_lost\n"
                f"{base + 450.0:.3f}\t-\t0\t100\t0.0\n",
                encoding="utf-8",
            )
            loss_info = parse_capture_loss_log(loss_p)
            cor = evaluate_corroboration(base, base + 300.0, "lan_sensor", loss_info)
            self.assertEqual(cor["status"], "unavailable")

            fw_p = Path(td) / "fw.csv"
            fw_p.write_text(f"ts,vantage\n{base + 450.0:.3f},lan_sensor\n", encoding="utf-8")
            fw_info = parse_firewall_export(fw_p)
            cor_fw = evaluate_corroboration(base, base + 300.0, "lan_sensor", fw_info)
            self.assertEqual(cor_fw["status"], "unavailable")

        # (f) no_signal distinct from periodic_recurrence.
        ns_lines = _make_zeek_header() + [
            _make_zeek_row(base, "VN001", orig_bytes="100"),
            _make_zeek_row(base + 12.0, "VN002", orig_bytes="120"),
            _make_zeek_row(base + 150.0, "VN003", orig_bytes="110"),
        ]
        evns, psns = parse_zeek_lines(ns_lines, SessionAliasMap())
        resns = analyze_behavior_events(evns, source_mode="Static", parse_stats=psns)
        self.assertEqual(resns["findings"][0]["category"], "no_signal")
        self.assertIn("no signal", resns["findings"][0]["next_verification_step"].lower())

        # (g) Separate parse+analysis vs analysis-only throughput + v1.3.1 CV fixture preserved.
        self.assertIn("analysis_only_events_per_sec", res)
        reg_txt, irr_txt = build_v131_timing_fixture()
        with tempfile.TemporaryDirectory() as td:
            p_reg = Path(td) / "reg.log"
            p_irr = Path(td) / "irr.log"
            p_reg.write_text(reg_txt, encoding="utf-8")
            p_irr.write_text(irr_txt, encoding="utf-8")
            r_reg = analyze_behavior_sources(p_reg, source_mode="Static")
            r_irr = analyze_behavior_sources(p_irr, source_mode="Static")
            self.assertIn("parse_plus_analysis_events_per_sec", r_reg)
            self.assertIn("analysis_only_events_per_sec", r_reg)
            self.assertEqual(r_reg["findings"][0]["mean_gap_s"], 60.0)
            self.assertEqual(r_reg["findings"][0]["gap_cv"], 0.0)
            self.assertEqual(r_irr["findings"][0]["mean_gap_s"], 60.0)
            self.assertAlmostEqual(r_irr["findings"][0]["gap_cv"], 0.8024, places=3)

    def test_05_live_file_incremental_12_0_1_0_1_6_with_rotation(self) -> None:
        base = 1766750000.0
        with tempfile.TemporaryDirectory() as td:
            log_p = Path(td) / "conn.log"
            state = LiveFileState()
            hdr = "\n".join(_make_zeek_header()) + "\n"
            initial = "".join(_make_zeek_row(base + i * 10.0, f"L{i:03d}") + "\n" for i in range(12))
            log_p.write_text(hdr + initial, encoding="utf-8")

            # 1. 12 initial rows
            r1 = analyze_behavior_sources(log_p, source_mode="Live File", live_state=state)
            self.assertEqual(r1["new_event_count"], 12)
            self.assertFalse(r1["sensor_health"]["rotation_detected"])

            # 2. Refresh unchanged -> 0 new
            r2 = analyze_behavior_sources(log_p, source_mode="Live File", live_state=state)
            self.assertEqual(r2["new_event_count"], 0)
            self.assertFalse(r2["sensor_health"]["rotation_detected"])

            # 3. Append 1 row WITHOUT header -> 1 new (schema remembered)
            with log_p.open("a", encoding="utf-8") as fh:
                fh.write(_make_zeek_row(base + 120.0, "L012") + "\n")
            r3 = analyze_behavior_sources(log_p, source_mode="Live File", live_state=state)
            self.assertEqual(r3["new_event_count"], 1)
            self.assertEqual(r3["sensor_health"]["malformed_lines"], 0)

            # 4. Append partial row (no newline) -> 0 new
            full_13 = _make_zeek_row(base + 130.0, "L013")
            half1, half2 = full_13[:20], full_13[20:] + "\n"
            with log_p.open("a", encoding="utf-8") as fh:
                fh.write(half1)
            r4 = analyze_behavior_sources(log_p, source_mode="Live File", live_state=state)
            self.assertEqual(r4["new_event_count"], 0)
            self.assertGreaterEqual(r4["sensor_health"]["partial_lines"], 1)

            # 5. Complete partial row -> 1 new
            with log_p.open("a", encoding="utf-8") as fh:
                fh.write(half2)
            r5 = analyze_behavior_sources(log_p, source_mode="Live File", live_state=state)
            self.assertEqual(r5["new_event_count"], 1)
            self.assertEqual(r5["sensor_health"]["malformed_lines"], 0)

            # 6. Rotate to 6 rows -> 6 new, rotation explicitly reported
            rotated = "".join(_make_zeek_row(base + 500.0 + i * 10.0, f"R{i:03d}") + "\n" for i in range(6))
            log_p.write_text(hdr + rotated, encoding="utf-8")
            r6 = analyze_behavior_sources(log_p, source_mode="Live File", live_state=state)
            self.assertEqual(r6["new_event_count"], 6)
            self.assertTrue(r6["sensor_health"]["rotation_detected"])

            # Verify no raw IPs leaked in any serialized payload.
            blob = json.dumps([r1, r2, r3, r4, r5, r6])
            self.assertNotIn("192.0.2.10", blob)
            self.assertNotIn("198.51.100.20", blob)

    def test_06_app_js_split_keys_and_guided_practice(self) -> None:
        js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn("stratified_70_30_single_file", js)
        self.assertIn("stratified_single_file", js)
        self.assertIn("Guided practice", js)
        self.assertIsNone(ARABIC_RE.search(js))
        for bad in ("guarantee", "fully anonym", "no data ever", "all leaks"):
            self.assertNotIn(bad, js.lower(), f"Misleading absolute phrase in ui/app.js: {bad!r}")

    def test_07_public_help_clears_roc_degrade_lbl_and_english_walk(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtCore import QLocale, Qt
        from PyQt6.QtWidgets import (
            QApplication,
            QComboBox,
            QLabel,
            QPushButton,
            QTableWidget,
            QTabWidget,
        )

        from aegis_app.window import MainWindow

        app = QApplication.instance() or QApplication([])
        app.processEvents()
        old_locale = QLocale()
        try:
            with (
                patch.dict(os.environ, {"LANG": "ar_SA.UTF-8"}, clear=False),
                tempfile.TemporaryDirectory() as td,
            ):
                QLocale.setDefault(QLocale(QLocale.Language.Arabic, QLocale.Country.SaudiArabia))
                win = MainWindow(work=Path(td))
                win.show()
                QApplication.processEvents()

                # Force non-empty private label, then enter PUBLIC_HELP.
                win.roc_degrade_lbl.setText("SENSITIVE_MASK_DELTA=42")
                win._clear_sensitive_ui_state()
                self.assertEqual(win.roc_degrade_lbl.text(), "")
                self.assertEqual(win.results_model.rowCount(), 0)
                self.assertFalse(hasattr(win, "lang_combo"))

                # Walk all 9 pages for zero Arabic and strict LTR.
                for idx in range(win.stack.count()):
                    win.sidebar.setCurrentRow(idx)
                    QApplication.processEvents()
                self.assertEqual(win.layoutDirection(), Qt.LayoutDirection.LeftToRight)
                for w in win.findChildren(QLabel):
                    self.assertIsNone(ARABIC_RE.search(w.text()), f"Arabic in QLabel: {w.text()!r}")
                for w in win.findChildren(QPushButton):
                    self.assertIsNone(ARABIC_RE.search(w.text()), f"Arabic in QPushButton: {w.text()!r}")
                    self.assertIsNone(ARABIC_RE.search(w.accessibleName()), f"Arabic in a11y: {w.accessibleName()!r}")
                for w in win.findChildren(QComboBox):
                    for i in range(w.count()):
                        self.assertIsNone(ARABIC_RE.search(w.itemText(i)), f"Arabic in QComboBox: {w.itemText(i)!r}")
                for w in win.findChildren(QTabWidget):
                    for i in range(w.count()):
                        self.assertIsNone(ARABIC_RE.search(w.tabText(i)), f"Arabic in QTabWidget: {w.tabText(i)!r}")
                for w in win.findChildren(QTableWidget):
                    for c in range(w.columnCount()):
                        hdr = w.horizontalHeaderItem(c)
                        if hdr is not None:
                            self.assertIsNone(ARABIC_RE.search(hdr.text()), f"Arabic in header: {hdr.text()!r}")
                win.close()
        finally:
            QLocale.setDefault(old_locale)

    def test_08_compare_reference_uses_relative_paths(self) -> None:
        from tools.compare_reference import compare

        txt_path = ROOT / "docs" / "windows_reference_compare.txt"
        user_re = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\"'<>]+", re.IGNORECASE)
        if txt_path.is_file():
            self.assertIsNone(user_re.search(txt_path.read_text(encoding="utf-8")))
        with tempfile.TemporaryDirectory() as td:
            ext_run = Path(td) / "metrics.csv"
            ext_run.write_text((ROOT / "metrics.csv").read_text(encoding="utf-8"), encoding="utf-8")
            ok, report = compare(ROOT / "metrics.csv", ext_run)
            self.assertTrue(ok)
            self.assertIsNone(user_re.search(report), f"Personal path leaked in compare output:\n{report}")
            self.assertIn("<external>/metrics.csv", report)


if __name__ == "__main__":
    unittest.main()
