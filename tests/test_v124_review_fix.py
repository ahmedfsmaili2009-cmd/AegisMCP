"""Real PyQt6 button-click regression suite for AegisMCP v1.2.4 review fixes.

Only native file pickers (QFileDialog.getOpenFileNames / getSaveFileName) are mocked.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QApplication, QComboBox, QFileDialog

from aegis import ingestion as ing
from aegis import service
from aegis.custom_data import run_custom_study
from aegis.demo import run_demo_study
from aegis_app.setup_dialog import SetupDialog
from aegis_app.window import MainWindow


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if isinstance(app, QApplication):
        return app
    return QApplication([])


def _write_custom_csv(path: Path, *, rows: int = 12, prefix: str = "F", label_offset: int = 0) -> Path:
    lines = ["uid,duration,orig_bytes,resp_bytes,orig_pkts,resp_pkts,proto,service,conn_state,label"]
    for i in range(rows):
        mal = 1 if (i + label_offset) % 2 == 0 else 0
        dur = round(0.1 * (i + 1) + (0.05 if mal else 0.0), 3)
        ob = 100 + i * 20 + (500 if mal else 0)
        rb = 50 + i * 10 + (200 if mal else 0)
        op = 2 + (i % 5) + (4 if mal else 0)
        rp = 1 + (i % 3) + (2 if mal else 0)
        proto = "tcp" if mal else "udp"
        svc = "http" if mal else "dns"
        st = "S0" if mal else "SF"
        lines.append(f"{prefix}-{i:04d},{dur},{ob},{rb},{op},{rp},{proto},{svc},{st},{mal}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class TestV124ReviewFix(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def test_01_setup_dialog_real_import_button_and_cancel(self) -> None:
        real_cache = ROOT / "data" / "cache"
        real_logs = [str(real_cache / f"{cid}.log") for cid in (8, 20, 21, 44)]
        if not all(Path(p).is_file() for p in real_logs):
            self.skipTest("Verified IoT-23 cache not present")

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            win = MainWindow(work=work)
            try:
                self.assertIn("0/4", win.card_cache.value_label.text())
                # 1. Cancel picker -> no change, remains 0/4.
                dlg1 = SetupDialog(win._runner, work, lang="en", session_state=win._session_state, parent=win)
                with mock.patch.object(QFileDialog, "getOpenFileNames", return_value=([], "")) as pick:
                    dlg1.import_local_btn.click()
                pick.assert_called_once()
                self.assertFalse(dlg1.imported_any)
                dlg1.close()
                dlg1.setParent(None)
                dlg1.deleteLater()
                if dlg1.imported_any:
                    win._refresh_cache_only()
                self.assertIn("0/4", win.card_cache.value_label.text())

                # 2. Import 4 verified local files via real open_setup_dialog() button flow.
                drive_errors: list[BaseException] = []

                def _drive_setup() -> None:
                    dlg = QApplication.activeModalWidget()
                    if not isinstance(dlg, SetupDialog):
                        cands = [d for d in win.findChildren(SetupDialog) if d is not dlg1]
                        dlg = cands[-1] if cands else None
                    try:
                        self.assertIsInstance(dlg, SetupDialog)
                        assert isinstance(dlg, SetupDialog)
                        with mock.patch.object(QFileDialog, "getOpenFileNames", return_value=(real_logs, "")) as pick:
                            dlg.import_local_btn.click()
                        pick.assert_called_once()
                        self.assertTrue(dlg.imported_any)
                        self.assertTrue(all(bar.value() == 100 for bar in dlg._bars.values()))
                    except (AssertionError, OSError, ValueError, RuntimeError) as exc:
                        drive_errors.append(exc)
                    finally:
                        if isinstance(dlg, SetupDialog):
                            dlg.reject()

                QTimer.singleShot(50, _drive_setup)
                win.open_setup_dialog()
                if drive_errors:
                    raise drive_errors[0]
                self.assertIn("4/4", win.card_cache.value_label.text())
                self.assertIn("Retrain Reference Offline", win.home_primary_btn.text())
            finally:
                win.close()

    def test_02_blind_review_real_buttons_before_and_after_reveal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            folder = run_demo_study(work=work, use_mcp=False)
            win = MainWindow(work=work)
            try:
                win.refresh_all(preferred_folder=folder)
                win.sidebar.setCurrentRow(4)
                win.blind_load_btn.click()
                total = win.blind_table.rowCount()
                self.assertGreater(total, 0)
                for i in range(total):
                    cb = win.blind_table.cellWidget(i, 5)
                    self.assertIsInstance(cb, QComboBox)
                    cb.setCurrentIndex(1)  # review

                # Export BEFORE reveal via real button click.
                csv_pre = work / "pre_reveal.csv"
                with mock.patch.object(QFileDialog, "getSaveFileName", return_value=(str(csv_pre), "")) as save:
                    win.blind_export_btn.click()
                save.assert_called_once()
                with csv_pre.open("r", encoding="utf-8-sig", newline="") as fh:
                    rows_pre = list(csv.DictReader(fh))
                self.assertEqual(len(rows_pre), total)
                self.assertEqual(rows_pre[0]["decision"], "review")
                self.assertEqual(rows_pre[0]["label_if_revealed"], "")
                self.assertEqual(rows_pre[0]["attempt_type"], "unrevealed")

                # Reveal via real button click.
                win.blind_reveal_btn.click()
                summary = win.blind_result_lbl.text()
                self.assertNotIn("Practice Attempt", summary)
                self.assertFalse(win.blind_reveal_btn.isEnabled())
                for i in range(total):
                    self.assertFalse(win.blind_table.cellWidget(i, 5).isEnabled())

                # Export AFTER reveal via real button click.
                csv_post = work / "post_reveal.csv"
                with mock.patch.object(QFileDialog, "getSaveFileName", return_value=(str(csv_post), "")) as save:
                    win.blind_export_btn.click()
                save.assert_called_once()
                with csv_post.open("r", encoding="utf-8-sig", newline="") as fh:
                    rows_post = list(csv.DictReader(fh))
                self.assertEqual(rows_post[0]["decision"], "review")
                self.assertIn(rows_post[0]["label_if_revealed"], ("0", "1"))
                self.assertEqual(rows_post[0]["attempt_type"], "blind")
                self.assertEqual(win.blind_result_lbl.text(), summary)

                # Clear -> re-decide -> reveal -> export practice retry.
                win.blind_clear_btn.click()
                self.assertEqual(win.blind_table.item(0, 6).text(), "?")
                for i in range(total):
                    cb = win.blind_table.cellWidget(i, 5)
                    self.assertTrue(cb.isEnabled())
                    cb.setCurrentIndex(2)  # dismiss
                win.blind_reveal_btn.click()
                self.assertIn("Practice Attempt", win.blind_result_lbl.text())
                csv_prac = work / "practice_retry.csv"
                with mock.patch.object(QFileDialog, "getSaveFileName", return_value=(str(csv_prac), "")) as save:
                    win.blind_export_btn.click()
                save.assert_called_once()
                with csv_prac.open("r", encoding="utf-8-sig", newline="") as fh:
                    rows_prac = list(csv.DictReader(fh))
                self.assertEqual(rows_prac[0]["decision"], "dismiss")
                self.assertEqual(rows_prac[0]["attempt_type"], "practice")
            finally:
                win.close()

    def test_03_single_session_overlap_sequence_blind_blind_practice_blind(self) -> None:
        real_cache = ROOT / "data" / "cache"
        if not all((real_cache / f"{cid}.log").is_file() for cid in (8, 20, 21, 44)):
            self.skipTest("Verified IoT-23 cache not present")

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            dst_cache = work / "data" / "cache"
            dst_cache.mkdir(parents=True, exist_ok=True)
            for cid in (8, 20, 21, 44):
                shutil.copy2(real_cache / f"{cid}.log", dst_cache / f"{cid}.log")

            demo_dir = run_demo_study(work=work, use_mcp=False)
            train_csv = _write_custom_csv(work / "train.csv", rows=24, prefix="TR")
            test_a = _write_custom_csv(work / "test_a.csv", rows=12, prefix="TA", label_offset=1)
            test_a_renamed = work / "test_a_renamed.csv"
            shutil.copy2(test_a, test_a_renamed)
            custom_dir_1 = run_custom_study(train_csv, test_a, work=work, use_mcp=False)
            custom_dir_2 = run_custom_study(train_csv, test_a_renamed, work=work, use_mcp=False)
            ref_dir = service.run_study(online=False, use_mcp=True, work=work)

            win = MainWindow(work=work)
            try:
                attempts: list[str] = []
                eids_sets: list[set[str]] = []
                for folder in (demo_dir, custom_dir_1, custom_dir_2, ref_dir):
                    win.refresh_all(preferred_folder=folder)
                    win.blind_load_btn.click()
                    eids_sets.append({str(e) for e in win._blind_queue["eids"]})
                    for i in range(win.blind_table.rowCount()):
                        win.blind_table.cellWidget(i, 5).setCurrentIndex(1)
                    win.blind_reveal_btn.click()
                    out_csv = work / f"attempt_{len(attempts)}.csv"
                    with mock.patch.object(QFileDialog, "getSaveFileName", return_value=(str(out_csv), "")):
                        win.blind_export_btn.click()
                    with out_csv.open("r", encoding="utf-8-sig", newline="") as fh:
                        attempts.append(next(csv.DictReader(fh))["attempt_type"])
                # Confirm IDs actually overlapped across datasets (e.g. demo vs custom vs reference).
                self.assertTrue(eids_sets[0] & eids_sets[1], f"Expected overlap between demo & custom: {eids_sets[0]} vs {eids_sets[1]}")
                self.assertTrue(eids_sets[1] & eids_sets[3], f"Expected overlap between custom & ref: {eids_sets[1]} vs {eids_sets[3]}")
                self.assertEqual(attempts, ["blind", "blind", "practice", "blind"])
            finally:
                win.close()

    def test_04_small_custom_investigation_and_demo_no_iot23_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            # 1. Synthetic demo reports must contain zero IoT-23 manifest SHA-256 hashes.
            demo_dir = run_demo_study(work=work, use_mcp=False)
            demo_meta = json.loads((demo_dir / "metadata.json").read_text(encoding="utf-8"))
            self.assertNotIn("sha256", demo_meta)
            iot_hashes = [m["sha256"] for m in ing.MANIFEST["captures"].values()]
            for html_name in ("AegisMCP_Public.html", "Results.html"):
                html_txt = (demo_dir / html_name).read_text(encoding="utf-8")
                for h in iot_hashes:
                    self.assertNotIn(h, html_txt, f"IoT-23 hash leaked into demo {html_name}")
            self.assertIn("Demo Capture 44", (demo_dir / "Investigation.md").read_text(encoding="utf-8"))

            # 2. Small custom test split (12 rows, budget K=20) -> effective K=12 & Custom Test Split.
            train_csv = _write_custom_csv(work / "train.csv", rows=24, prefix="TR")
            test_csv = _write_custom_csv(work / "test.csv", rows=12, prefix="TE", label_offset=1)
            custom_dir = run_custom_study(train_csv, test_csv, work=work, use_mcp=False)
            inv_md = (custom_dir / "Investigation.md").read_text(encoding="utf-8")
            self.assertIn("Custom Test Split", inv_md)
            self.assertIn("20 (effective K=12)", inv_md)
            self.assertIn("inside top-12", inv_md)
            self.assertNotIn("Capture 44", inv_md)

            res_en = service.investigate_scope(custom_dir, cid=44, budget=20, model="RF", variant="original", use_mcp=True, lang="en")
            self.assertIn("Custom Test Split", res_en["text"])
            self.assertIn("20 (effective K=12)", res_en["text"])
            self.assertIn("inside top-12", res_en["text"])
            self.assertNotIn("Capture 44", res_en["text"])

            # Passing legacy lang="ar" still outputs English-only summary.
            res_ar = service.investigate_scope(custom_dir, cid=44, budget=20, model="RF", variant="original", use_mcp=True, lang="ar")
            self.assertIn("Custom Test Split", res_ar["text"])
            self.assertIn("20 (effective K=12)", res_ar["text"])
            self.assertNotIn("Capture 44", res_ar["text"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
