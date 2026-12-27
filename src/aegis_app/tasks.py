"""Single-task runner isolating heavy ML/IO/network work in a spawn child process.

Non-blocking cancellation: terminate() is called without joining on the Qt UI thread.
The QThread bridge waits for child exit off-thread and is retained until QThread.finished.
Generation counters drop any stale signals from cancelled or previous runs.
"""

from __future__ import annotations

import multiprocessing
import queue as std_queue
from typing import Any

from PyQt6.QtCore import QObject, QThread, pyqtSignal

from aegis.worker import worker_main


class _QueueBridge(QThread):
    message = pyqtSignal(int, dict)
    ended = pyqtSignal(int, bool, object)

    def __init__(self, gen: int, proc: Any, q: Any, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._gen = gen
        self._proc = proc
        self._q = q
        self._got_terminal = False
        self._stop = False

    def request_stop(self) -> None:
        self._stop = True

    def run(self) -> None:
        while not self._stop:
            try:
                msg = self._q.get(timeout=0.1)
            except std_queue.Empty:
                if not self._proc.is_alive():
                    while True:
                        try:
                            msg = self._q.get_nowait()
                        except std_queue.Empty:
                            break
                        if msg.get("type") in ("done", "error"):
                            self._got_terminal = True
                        self.message.emit(self._gen, msg)
                    break
                continue
            except (EOFError, OSError, ValueError):
                break
            if msg.get("type") in ("done", "error"):
                self._got_terminal = True
                self.message.emit(self._gen, msg)
                break
            self.message.emit(self._gen, msg)
        self._proc.join(timeout=5)
        if self._proc.is_alive():
            try:
                self._proc.kill()
            except OSError:
                pass
            self._proc.join(timeout=2)
        exit_code = self._proc.exitcode
        try:
            self._q.close()
        except OSError:
            pass
        self.ended.emit(self._gen, self._got_terminal, exit_code)


class TaskRunner(QObject):
    """Runs at most one background spawn worker at a time and emits Qt signals."""

    started = pyqtSignal(str)
    progress = pyqtSignal(dict)
    done = pyqtSignal(str, dict)
    failed = pyqtSignal(str, dict)
    busy_changed = pyqtSignal(bool)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._ctx = multiprocessing.get_context("spawn")
        self._proc: Any = None
        self._queue: Any = None
        self._bridge: _QueueBridge | None = None
        self._retired_bridges: list[_QueueBridge] = []
        self._task: str = ""
        self._cancelled = False
        self._gen = 0
        self._active_pids: set[int] = set()

    def is_running(self) -> bool:
        return self._bridge is not None

    def active_pids(self) -> set[int]:
        return set(self._active_pids)

    def start(self, task: str, **kwargs: Any) -> bool:
        if self.is_running():
            return False
        self._gen += 1
        gen = self._gen
        self._task = task
        self._cancelled = False
        self._queue = self._ctx.Queue()
        proc = self._ctx.Process(
            target=worker_main,
            args=(task, kwargs, self._queue),
            daemon=True,
        )
        self._proc = proc
        proc.start()
        if proc.pid is not None:
            self._active_pids.add(int(proc.pid))
        bridge = _QueueBridge(gen, proc, self._queue, self)
        self._bridge = bridge
        bridge.message.connect(self._on_message)
        bridge.ended.connect(self._on_ended)
        bridge.finished.connect(lambda b=bridge: self._cleanup_bridge(b))
        self.busy_changed.emit(True)
        self.started.emit(task)
        bridge.start()
        return True

    def cancel(self) -> None:
        """Request non-blocking cancellation; child join happens on the bridge thread."""
        if not self.is_running():
            return
        self._cancelled = True
        if self._bridge is not None:
            self._bridge.request_stop()
        if self._proc is not None and self._proc.is_alive():
            try:
                self._proc.terminate()
            except OSError:
                pass

    def shutdown(self, timeout_ms: int = 4000) -> None:
        """Called during application/window close to guarantee zero orphan child processes."""
        self.cancel()
        bridges = list(self._retired_bridges)
        if self._bridge is not None:
            bridges.append(self._bridge)
        for b in bridges:
            if b.isRunning():
                b.wait(timeout_ms)
        if self._proc is not None and self._proc.is_alive():
            try:
                self._proc.kill()
            except OSError:
                pass
            self._proc.join(timeout=2)
        self._active_pids.clear()

    def _on_message(self, gen: int, msg: dict[str, Any]) -> None:
        if gen != self._gen or self._cancelled:
            return
        mtype = msg.get("type")
        if mtype == "progress":
            self.progress.emit(msg)
        elif mtype == "done":
            self.done.emit(self._task, msg.get("result", {}))
        elif mtype == "error":
            self.failed.emit(self._task, msg)

    def _on_ended(self, gen: int, got_terminal: bool, exit_code: Any) -> None:
        if gen != self._gen:
            return
        task = self._task
        was_cancelled = self._cancelled
        if self._proc is not None and self._proc.pid is not None:
            self._active_pids.discard(int(self._proc.pid))
        if self._bridge is not None:
            self._retired_bridges.append(self._bridge)
        self._proc = None
        self._queue = None
        self._bridge = None
        self._task = ""
        self.busy_changed.emit(False)
        if not got_terminal:
            if was_cancelled:
                self.failed.emit(task, {"kind": "cancelled", "message": "Cancelled"})
            else:
                self.failed.emit(
                    task,
                    {
                        "kind": "internal",
                        "message": f"Worker exited unexpectedly (code={exit_code})",
                    },
                )

    def _cleanup_bridge(self, bridge: _QueueBridge) -> None:
        if bridge in self._retired_bridges:
            self._retired_bridges.remove(bridge)
        bridge.deleteLater()
