"""Offscreen PyQt6 GUI tests: English LTR default, optional Arabic RTL, blind reset, accessibility, and states."""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QAction
    from PyQt6.QtWidgets import QApplication, QComboBox, QLabel, QPushButton

    HAS_PYQT6 = True
except ImportError:
    HAS_PYQT6 = False

from aegis.common import ROOT

ARABIC_RE = re.compile(r"[\u0600-\u06FF]")


@unittest.skipUnless(HAS_PYQT6, "PyQt6 not installed")
class DesktopGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from aegis_app.ui_kit.pyqt6_components import apply_dpi_awareness

        apply_dpi_awareness()
        cls.app = QApplication.instance() or QApplication(sys.argv)

    def test_fresh_english_default_no_arabic_and_buttons(self):
        from aegis_app.window import MainWindow

        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(work=Path(td))
            try:
                # Fresh profile MUST be English LTR only with zero language switcher and zero Arabic text.
                self.assertEqual(win.layoutDirection(), Qt.LayoutDirection.LeftToRight)
                self.assertFalse(hasattr(win, "lang_combo"))
                self.assertIsNone(ARABIC_RE.search(win.windowTitle()))
                for lbl in win.findChildren(QLabel):
                    self.assertIsNone(ARABIC_RE.search(lbl.text()), f"Arabic leaked in EN mode: {lbl.text()!r}")

                self.assertEqual(win.results_model.rowCount(), 0)
                self.assertFalse(win.home_state.isHidden())
                self.assertFalse(win.blind_reveal_btn.isEnabled())

                buttons = win.findChildren(QPushButton)
                self.assertGreater(len(buttons), 20)
                for btn in buttons:
                    self.assertGreater(btn.receivers(btn.clicked), 0, f"Unwired button: {btn.text()!r}")
                    self.assertTrue(bool(btn.accessibleName()), f"Missing accessibleName: {btn.text()!r}")
                    self.assertIsNone(ARABIC_RE.search(btn.text()), f"Arabic button in EN mode: {btn.text()!r}")
                for act in win.findChildren(QAction):
                    self.assertGreater(act.receivers(act.triggered), 0, f"Unwired action: {act.text()!r}")

                # Theme toggle changes stylesheet while keeping LTR.
                light_qss = win.styleSheet()
                win.theme_combo.setCurrentIndex(1)
                dark_qss = win.styleSheet()
                self.assertNotEqual(light_qss, dark_qss)
                self.assertEqual(win.layoutDirection(), Qt.LayoutDirection.LeftToRight)
            finally:
                win.close()

    def test_real_run_loads_48_rows_and_blind_reset_on_scope_change(self):
        from aegis import service
        from aegis_app.window import MainWindow

        runs = [r for r in service.list_runs(ROOT, workflow="reference") if r["state"] == "complete"]
        if not runs:
            self.skipTest("No completed reference run in workspace")
        win = MainWindow(work=ROOT)
        try:
            self.assertEqual(win.results_model.rowCount(), 48)
            win.sidebar.setCurrentRow(4)
            win._load_blind_queue()
            self.assertEqual(win.blind_table.rowCount(), 20)
            self.assertFalse(win.blind_reveal_btn.isEnabled())
            for row in range(19):
                w = win.blind_table.cellWidget(row, 5)
                self.assertIsInstance(w, QComboBox)
                w.setCurrentIndex(1)
            self.assertFalse(win.blind_reveal_btn.isEnabled())
            win.blind_table.cellWidget(19, 5).setCurrentIndex(2)
            self.assertTrue(win.blind_reveal_btn.isEnabled())

            # Changing scope MUST clear table, decisions, and disable reveal!
            win.blind_budget.setCurrentIndex(1)
            self.assertEqual(win.blind_table.rowCount(), 0)
            self.assertEqual(len(win._blind_decisions), 0)
            self.assertFalse(win.blind_reveal_btn.isEnabled())
        finally:
            win.close()
