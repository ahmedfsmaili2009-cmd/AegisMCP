"""Run 10 train/cancel/restart stress cycles and capture synthetic-data-only GUI screenshots."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

if "--real-platform" not in sys.argv:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import psutil
from PyQt6.QtCore import QEventLoop, QTimer
from PyQt6.QtWidgets import QApplication

from aegis.demo import run_demo_study
from aegis_app.ui_kit.pyqt6_components import apply_dpi_awareness
from aegis_app.window import MainWindow


def run_stress_cycles(work: Path, cycles: int = 10) -> dict:
    win = MainWindow(work=work)
    max_cancel_ms = 0.0
    try:
        for i in range(cycles):
            loop = QEventLoop()
            ended = []

            def _on_busy(busy: bool, _ended: list[bool] = ended, _loop: QEventLoop = loop) -> None:
                if not busy:
                    _ended.append(True)
                    _loop.quit()

            win._runner.busy_changed.connect(_on_busy)
            started = win._runner.start("demo", work=str(work), use_mcp=True)
            assert started, f"Cycle {i} failed to start"
            # Let worker spawn briefly then cancel on UI thread and measure blocking time.
            QTimer.singleShot(120, loop.quit)
            loop.exec()
            t0 = time.perf_counter()
            win._runner.cancel()
            cancel_ms = (time.perf_counter() - t0) * 1000.0
            max_cancel_ms = max(max_cancel_ms, cancel_ms)
            if not ended:
                QTimer.singleShot(8000, loop.quit)
                loop.exec()
            win._runner.busy_changed.disconnect(_on_busy)
            assert not win._runner.is_running(), f"Cycle {i} still running after cancel"
        win.close()
        QApplication.processEvents()
        time.sleep(0.2)
        children = psutil.Process().children(recursive=True)
        return {
            "cycles": cycles,
            "max_cancel_ui_ms": round(max_cancel_ms, 2),
            "orphan_children": len(children),
        }
    finally:
        win.close()


def capture_synthetic_screenshots(work: Path, out_dir: Path) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    # Generate a purely synthetic demo run so ZERO private or real data appears in screenshots.
    run_demo_study(work=work, use_mcp=True)
    win = MainWindow(work=work)
    saved: list[str] = []
    try:
        win.resize(1280, 800)
        win.show()
        QApplication.processEvents()

        shots = [
            ("01_overview_en_light.png", 0, 0, 0),
            ("02_results_en_light.png", 1, 0, 0),
            ("03_roc_explain_en_dark.png", 2, 0, 1),
            ("04_privacy_center_en_light.png", 6, 0, 0),
            ("05_overview_ar_rtl.png", 0, 1, 0),
        ]
        for fname, page_idx, lang_idx, theme_idx in shots:
            win.lang_combo.setCurrentIndex(lang_idx)
            win.theme_combo.setCurrentIndex(theme_idx)
            win.sidebar.setCurrentRow(page_idx)
            QApplication.processEvents()
            pix = win.grab()
            dest = out_dir / fname
            pix.save(str(dest), "PNG")
            saved.append(fname)
    finally:
        win.close()
    return saved


def main() -> int:
    apply_dpi_awareness()
    app = QApplication(sys.argv)
    _ = app
    with tempfile.TemporaryDirectory(prefix="AegisStress_") as td:
        work = Path(td)
        stress = run_stress_cycles(work, cycles=10)
        print("STRESS_RESULT:", stress)
        assert stress["orphan_children"] == 0, stress
        assert stress["max_cancel_ui_ms"] < 250.0, stress
        shots = capture_synthetic_screenshots(work, ROOT / "docs" / "screenshots")
        print("SCREENSHOTS_SAVED:", shots)
    return 0


if __name__ == "__main__":
    import multiprocessing

    multiprocessing.freeze_support()
    raise SystemExit(main())
