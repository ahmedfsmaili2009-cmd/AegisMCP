"""Application bootstrap for AegisMCP PyQt6 desktop app."""

from __future__ import annotations

import argparse
import faulthandler
import json
import sys
import time
from pathlib import Path
from typing import Any

import psutil
from PyQt6.QtCore import QEventLoop, QTimer
from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import QApplication, QMessageBox

from aegis.common import ROOT, WORK
from aegis.logs import log_path, setup_logging
from aegis_app.ui_kit.pyqt6_components import apply_dpi_awareness
from aegis_app.window import MainWindow

_FAULT_STREAM: Any = None


def _icon_path() -> Path | None:
    for candidate in (ROOT / "packaging" / "icon" / "aegis.png", ROOT / "icon" / "aegis.png"):
        if candidate.is_file():
            return candidate
    return None


def _install_crash_handlers(work: Path) -> None:
    global _FAULT_STREAM
    logger = setup_logging(work)
    try:
        fault_file = log_path(work).with_name("fault.log")
        fault_file.parent.mkdir(parents=True, exist_ok=True)
        _FAULT_STREAM = fault_file.open("a", encoding="utf-8")
        faulthandler.enable(_FAULT_STREAM)
    except OSError:
        pass

    def _excepthook(exc_type: type[BaseException], exc_value: BaseException, _exc_tb: Any) -> None:
        # Log only the exception class name (never raw tracebacks, paths, or private data).
        logger.error("unhandled exception type=%s", exc_type.__name__)
        app = QApplication.instance()
        if app is not None and app.property("headless") is not True:
            QMessageBox.critical(
                None,
                "AegisMCP Error",
                f"Unexpected {exc_type.__name__}. Check logs/aegis.log for sanitized details.",
            )

    sys.excepthook = _excepthook


def _run_smoke(window: MainWindow, out_path: Path, train: bool) -> int:
    start = time.perf_counter()
    pages_visited = 0
    for idx in range(window.stack.count()):
        window.sidebar.setCurrentRow(idx)
        QApplication.processEvents()
        pages_visited += 1
    buttons_checked = 0
    from PyQt6.QtWidgets import QPushButton

    for btn in window.findChildren(QPushButton):
        buttons_checked += 1
        if not btn.accessibleName():
            raise RuntimeError(f"Button missing accessibleName: {btn.text()!r}")
    payload: dict[str, Any] = {
        "startup_ms": round((time.perf_counter() - start) * 1000.0, 2),
        "rss_bytes": int(psutil.Process().memory_info().rss),
        "pages": pages_visited,
        "buttons_checked": buttons_checked,
        "results_rows": window.results_model.rowCount(),
        "sklearn_loaded_in_gui": "sklearn" in sys.modules,
    }
    if train:
        loop = QEventLoop()
        outcome: dict[str, Any] = {}

        def on_done(task: str, res: dict[str, Any]) -> None:
            if task == "offline":
                outcome["ok"] = True
                outcome["result"] = res
                loop.quit()

        def on_fail(task: str, err: dict[str, Any]) -> None:
            if task == "offline":
                outcome["ok"] = False
                outcome["error"] = err
                loop.quit()

        window._runner.done.connect(on_done)
        window._runner.failed.connect(on_fail)
        QTimer.singleShot(120000, loop.quit)
        started = window._runner.start("offline", work=str(window._work), use_mcp=True)
        if not started:
            raise RuntimeError("Could not start smoke train worker")
        loop.exec()
        if not outcome.get("ok"):
            payload["train_error"] = outcome.get("error", {"kind": "timeout"})
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            return 1
        comp = outcome["result"].get("complete", {})
        payload["train_run_id"] = comp.get("run_id")
        payload["train_mode"] = comp.get("mode")
        payload["train_wall_seconds"] = comp.get("wall_seconds")
        payload["train_peak_rss_bytes"] = outcome["result"].get("peak_rss_bytes")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--smoke-test", help="Write JSON smoke-test metrics and exit")
    parser.add_argument("--smoke-train", action="store_true", help="Run offline train worker during smoke test")
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    apply_dpi_awareness()
    app = QApplication(sys.argv)
    app.setApplicationName("AegisMCP")
    app.setProperty("headless", bool(args.smoke_test))
    icon = _icon_path()
    if icon is not None:
        app.setWindowIcon(QIcon(str(icon)))

    _install_crash_handlers(WORK)
    window = MainWindow(work=WORK)

    if args.smoke_test:
        startup_elapsed_ms = (time.perf_counter() - t0) * 1000.0
        out_path = Path(args.smoke_test)
        code = _run_smoke(window, out_path, train=args.smoke_train)
        try:
            data = json.loads(out_path.read_text(encoding="utf-8"))
            data["total_startup_ms"] = round(startup_elapsed_ms, 2)
            out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass
        window.close()
        return code

    window.show()
    # Clean offline first launch: no forced setup modal or automatic download.
    return app.exec()
