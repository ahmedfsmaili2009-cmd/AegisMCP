"""Acceptance & regression gates for AegisMCP v1.3.1."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

from aegis.behavior import (
    SessionAliasMap,
    analyze_behavior_events,
    build_v131_timing_fixture,
    ensure_no_raw_ip,
    parse_zeek_lines,
)
from aegis.demo import run_demo_study
from aegis_app import __version__ as APP_VERSION
from aegis_app.window import MainWindow


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if isinstance(app, QApplication):
        return app
    return QApplication([])


class TestV131ReleaseGates(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def test_01_600_flow_arithmetic_fixture_and_html_report_copy(self) -> None:
        self.assertEqual(APP_VERSION, "1.3.2")
        # Exact synthetic arithmetic fixture: N=600, P=30, original hits 4/9/18/25 at K=5/10/20/50.
        n, p = 600, 30
        hits_orig = {5: 4, 10: 9, 20: 18, 50: 25}
        hits_mask = {20: 11, 50: 18}
        h20 = hits_orig[20]
        fp20 = 20 - h20
        cap20 = max(p - 20, 0)
        rank20 = min(p, 20) - h20
        prec20 = h20 / 20
        rec20 = h20 / p
        f1_20 = 2 * prec20 * rec20 / (prec20 + rec20)
        rand_exp20 = 20 * (p / n)
        self.assertEqual(fp20, 2)
        self.assertEqual(cap20, 10)
        self.assertEqual(rank20, 2)
        self.assertAlmostEqual(prec20, 0.90, places=6)
        self.assertAlmostEqual(rec20, 0.60, places=6)
        self.assertAlmostEqual(f1_20, 0.720, places=3)
        self.assertAlmostEqual(rand_exp20, 1.0, places=6)
        # Marginal cost of K=20 -> K=50: +7 positives and +23 benign reviews.
        d_pos = hits_orig[50] - hits_orig[20]
        d_benign = (50 - hits_orig[50]) - fp20
        self.assertEqual(d_pos, 7)
        self.assertEqual(d_benign, 23)
        self.assertEqual(hits_mask[20], 11)
        self.assertEqual(hits_mask[50], 18)

        # Verify updated defensible report wording in ui/app.js.
        app_js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("What if review time changes?", app_js)
        self.assertNotIn("ماذا لو تغيّر وقت المراجعة؟", app_js)
        self.assertIn("What if review budget K changes?", app_js)
        self.assertIn("not elapsed time", app_js)
        self.assertIn("stratified_single_file", app_js)
        self.assertIn("Zero exact matches alone cannot establish independence", app_js)
        self.assertIn("Private local report", app_js)
        self.assertIn("1.3.2", app_js)
        node_res = subprocess.run(["node", "--check", "ui/app.js"], check=False, cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(node_res.returncode, 0, node_res.stderr)

    def test_02_blind_detail_units_readable_inv_and_masked_roc_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            folder = run_demo_study(work=work, use_mcp=False)
            win = MainWindow(work=work)
            try:
                win.refresh_all(preferred_folder=folder)

                # 1. Blind Review 8-feature detail view with units, zero label/score leakage.
                win.sidebar.setCurrentRow(4)
                win.blind_load_btn.click()
                win.blind_table.selectRow(0)
                self.app.processEvents()
                detail = win.blind_detail_box.toPlainText()
                for token in ("duration (s)", "orig_bytes (B)", "resp_bytes (B)", "orig_pkts (count)", "resp_pkts (count)", "proto:", "service:", "conn_state:"):
                    self.assertIn(token, detail)
                for forbidden in ("Malicious (1)", "Benign (0)", "LR:", "RF:", "MLP:"):
                    self.assertNotIn(forbidden, detail)

                # 2. Readable Investigation view + collapsible Tool Provenance.
                win.sidebar.setCurrentRow(3)
                inv_txt = win.inv_text.toPlainText()
                self.assertIn("Readable Investigation Evidence", inv_txt)
                self.assertIn("Next check:", inv_txt)
                self.assertNotIn("/compare_models]", inv_txt)
                self.assertTrue(win.inv_calls_grp.isHidden())
                win.inv_prov_toggle_btn.click()
                self.assertFalse(win.inv_calls_grp.isHidden())
                win.inv_prov_toggle_btn.click()
                self.assertTrue(win.inv_calls_grp.isHidden())

                # 3. ROC masked mode explicitly labels Original Data Only importance & side-by-side degradation.
                win.sidebar.setCurrentRow(2)
                win.roc_variant.setCurrentText("masked")
                self.app.processEvents()
                self.assertIn("Original Data Only", win.imp_grp.title())
                self.assertIn("Original H=", win.roc_degrade_lbl.text())
                self.assertIn("Masked H=", win.roc_degrade_lbl.text())

                # 4. UI stays English LTR with no language selector.
                self.assertFalse(hasattr(win, "lang_combo"))
                self.assertEqual(win.layoutDirection(), Qt.LayoutDirection.LeftToRight)
                self.assertIn("Readable Investigation Evidence", win.inv_text.toPlainText())
                self.assertIn("Original Data Only", win.imp_grp.title())
            finally:
                win.close()

    def test_03_v131_timing_fixture_cv_08024_and_baseline_rule(self) -> None:
        reg_text, irr_text = build_v131_timing_fixture()
        ev_reg, ps_reg = parse_zeek_lines(reg_text.splitlines(), SessionAliasMap())
        ev_irr, ps_irr = parse_zeek_lines(irr_text.splitlines(), SessionAliasMap())
        self.assertEqual(len(ev_reg), 12)
        self.assertEqual(len(ev_irr), 12)
        self.assertAlmostEqual((ev_reg[-1].ts or 0) - (ev_reg[0].ts or 0), 660.0, places=2)
        self.assertAlmostEqual((ev_irr[-1].ts or 0) - (ev_irr[0].ts or 0), 660.0, places=2)

        res_reg = analyze_behavior_events(ev_reg, source_mode="Replay", parse_stats=ps_reg)
        res_irr = analyze_behavior_events(ev_irr, source_mode="Replay", parse_stats=ps_irr)
        fr = res_reg["findings"][0]
        fi = res_irr["findings"][0]
        self.assertAlmostEqual(fr["mean_gap_s"], 60.0, places=3)
        self.assertAlmostEqual(fi["mean_gap_s"], 60.0, places=3)
        self.assertAlmostEqual(fr["gap_cv"], 0.0, places=4)
        self.assertAlmostEqual(fi["gap_cv"], 0.8024, places=3)
        self.assertEqual(fr["gap_range_s"], 0.0)
        self.assertEqual(fi["gap_range_s"], 130.0)
        self.assertEqual(fr["cv_definition"], "population_std / mean")
        self.assertIn("no future events", fr["baseline_rule"])
        self.assertNotEqual(fr["signal_summary"], fi["signal_summary"])
        self.assertTrue(ensure_no_raw_ip(json.dumps(res_reg), ["192.0.2.10", "198.51.100.20"]))
        self.assertTrue(ensure_no_raw_ip(json.dumps(res_irr), ["192.0.2.10", "198.51.100.20"]))

    def test_04_checklist_controls_reachable_and_1366x768_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(work=Path(td))
            try:
                win.resize(1366, 768)
                win.show()
                win.sidebar.setCurrentRow(6)
                win.privacy_page.tabs.setCurrentIndex(1)
                self.app.processEvents()
                self.assertIsNotNone(win.privacy_page.refresh_chk_btn)
                self.assertIsNotNone(win.privacy_page.reset_chk_btn)
                self.assertFalse(win.privacy_page.refresh_chk_btn.isEnabled())  # OFF in PRIVATE_OFFLINE
                self.assertTrue(win.privacy_page.reset_chk_btn.isEnabled())

                win.sidebar.setCurrentRow(1)
                self.app.processEvents()
                rh = max(24, win.results_table.rowHeight(0))
                vp = win.results_table.viewport().height()
                self.assertGreaterEqual(vp, rh * 3)
            finally:
                win.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
