"""First-run IoT-23 consent, per-file download progress, offline retry, and quarantine dialog."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from aegis import ingestion as ing
from aegis import service
from aegis.privacy import REFERENCE_HOST, SessionMode, SessionState
from aegis_app.i18n import tr
from aegis_app.tasks import TaskRunner
from aegis_app.ui_kit.pyqt6_components import StudioButton


class SetupDialog(QDialog):
    """Guides explicit opt-in verified download of the 4 IoT-23 captures."""

    def __init__(
        self,
        runner: TaskRunner,
        work: Path,
        lang: str = "en",
        use_mcp: bool = True,
        session_state: SessionState | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._runner = runner
        self._work = Path(work)
        self._lang = lang
        self._use_mcp = use_mcp
        self._session_state = session_state
        self._owns_transition = False
        self._completed_folder: str | None = None
        self._imported_any = False
        self._bars: dict[int, QProgressBar] = {}
        self._byte_labels: dict[int, QLabel] = {}
        self._last_error_kind: str = ""

        self.setWindowTitle(tr(lang, "setup_title"))
        self.setMinimumWidth(560)
        self.setModal(True)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)

        title = QLabel(tr(lang, "setup_title"))
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        intro = QLabel(tr(lang, "setup_intro"))
        intro.setWordWrap(True)
        layout.addWidget(intro)

        card = QFrame()
        card.setObjectName("StudioCard")
        card_lay = QVBoxLayout(card)
        card_lay.setSpacing(8)
        for item in service.cache_status(self._work):
            cid = int(item["cid"])
            row = QHBoxLayout()
            lbl = QLabel(f"CTU-{cid} ({item['role']})")
            lbl.setMinimumWidth(120)
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(100 if item["verified"] else 0)
            bar.setAccessibleName(f"Download progress capture {cid}")
            blbl = QLabel(self._fmt_size(item["size"]) if item["present"] else "—")
            blbl.setMinimumWidth(85)
            blbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(lbl)
            row.addWidget(bar, 1)
            row.addWidget(blbl)
            card_lay.addLayout(row)
            self._bars[cid] = bar
            self._byte_labels[cid] = blbl
        layout.addWidget(card)

        self.stage_label = QLabel("")
        self.stage_label.setObjectName("Muted")
        self.stage_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.stage_label)

        self.error_label = QLabel("")
        self.error_label.setObjectName("ErrorText")
        self.error_label.setWordWrap(True)
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.setVisible(False)
        layout.addWidget(self.error_label)

        self.consent = QCheckBox(tr(lang, "setup_consent"))
        self.consent.setAccessibleName(tr(lang, "setup_consent"))
        self.consent.toggled.connect(self._sync_buttons)
        layout.addWidget(self.consent)

        btns = QHBoxLayout()
        self.start_btn = StudioButton(tr(lang, "setup_start"), variant="primary")
        self.start_btn.setEnabled(False)
        self.start_btn.clicked.connect(self._start)
        self.import_local_btn = StudioButton(tr(lang, "btn_import_local_ref"), variant="secondary")
        self.import_local_btn.clicked.connect(lambda _checked: self._import_local_reference())
        self.quarantine_btn = StudioButton(tr(lang, "setup_quarantine"), variant="danger")
        self.quarantine_btn.setVisible(False)
        self.quarantine_btn.clicked.connect(self._quarantine_and_retry)
        self.cancel_btn = StudioButton(tr(lang, "cancel"), variant="secondary")
        self.cancel_btn.clicked.connect(self._cancel_or_close)
        btns.addWidget(self.start_btn)
        btns.addWidget(self.import_local_btn)
        btns.addWidget(self.quarantine_btn)
        btns.addStretch()
        btns.addWidget(self.cancel_btn)
        layout.addLayout(btns)

        self._runner.progress.connect(self._on_progress)
        self._runner.done.connect(self._on_done)
        self._runner.failed.connect(self._on_failed)
        self._runner.busy_changed.connect(self._on_busy)

    @property
    def completed_folder(self) -> str | None:
        return self._completed_folder

    @property
    def imported_any(self) -> bool:
        return self._imported_any

    @staticmethod
    def _fmt_size(num: int) -> str:
        if num >= 1_000_000:
            return f"{num / 1_000_000:.2f} MB"
        if num >= 1000:
            return f"{num / 1000:.1f} KB"
        return f"{num} B"

    def _sync_buttons(self) -> None:
        busy = self._runner.is_running()
        self.start_btn.setEnabled(self.consent.isChecked() and not busy)
        self.consent.setEnabled(not busy)

    def _enter_reference_setup(self) -> dict[str, Any]:
        if self._session_state is None:
            ss = SessionState()
        else:
            ss = self._session_state
        ss.begin_transition(SessionMode.REFERENCE_SETUP, "User-approved IoT-23 fetch")
        ss.complete_transition(SessionMode.REFERENCE_SETUP, private_workspace_active=False)
        self._owns_transition = self._session_state is not None
        grant = ss.issue_grant(
            operation="reference_download",
            url=f"https://{REFERENCE_HOST}/publicDatasets/IoT-23-Dataset/IndividualScenarios/",
            max_uses=4,
            timeout_seconds=60,
            ttl_seconds=180,
        )
        return ss.snapshot(grant=grant, consume=True)

    def _restore_private_mode(self) -> None:
        if self._session_state is not None and self._owns_transition:
            self._session_state.begin_transition(SessionMode.PRIVATE_OFFLINE, "Reference setup ended")
            self._session_state.complete_transition(SessionMode.PRIVATE_OFFLINE, private_workspace_active=True)
            self._owns_transition = False

    def _start(self) -> None:
        if not self.consent.isChecked():
            return
        self.error_label.setVisible(False)
        self.quarantine_btn.setVisible(False)
        self.stage_label.setText(tr(self._lang, "running"))
        snapshot = self._enter_reference_setup()
        self._runner.start("setup", work=str(self._work), use_mcp=self._use_mcp, session_snapshot=snapshot)

    def _import_local_reference(self, files_override: list[str] | None = None) -> dict[str, int]:
        """Offline import: bounded read, SHA-256 verify BEFORE atomic temp+replace write."""
        if files_override is not None:
            files = list(files_override)
        else:
            files, _ = QFileDialog.getOpenFileNames(
                self,
                tr(self._lang, "btn_import_local_ref"),
                str(self._work),
                "IoT-23 Logs (*.log *.labeled);;All (*.*)",
            )
        if not files:
            return {"matched": 0, "rejected": 0}
        cache_dir = self._work / "data" / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        import hashlib
        import os
        import tempfile

        expected_by_hash = {meta["sha256"]: int(cid_s) for cid_s, meta in ing.MANIFEST["captures"].items()}
        matched = 0
        rejected = 0
        for fstr in files:
            p = Path(fstr)
            try:
                if not p.is_file():
                    rejected += 1
                    continue
                if p.stat().st_size > ing.LIMIT:
                    rejected += 1
                    continue
                with p.open("rb") as fh:
                    raw = fh.read(ing.LIMIT + 1)
                if len(raw) > ing.LIMIT:
                    rejected += 1
                    continue
                digest = hashlib.sha256(raw).hexdigest()
                cid = expected_by_hash.get(digest)
                if cid is None:
                    rejected += 1
                    continue
                dest = cache_dir / f"{cid}.log"
                fd, tmp_name = tempfile.mkstemp(prefix=f".aegis_{cid}_", suffix=".tmp", dir=str(cache_dir))
                try:
                    with os.fdopen(fd, "wb") as tmp_fh:
                        tmp_fh.write(raw)
                        tmp_fh.flush()
                        os.fsync(tmp_fh.fileno())
                    os.replace(tmp_name, dest)
                except OSError:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    rejected += 1
                    continue
                self._bars[cid].setValue(100)
                self._byte_labels[cid].setText(self._fmt_size(len(raw)))
                matched += 1
                self._imported_any = True
            except OSError:
                rejected += 1
        self.stage_label.setText(f"Offline import: {matched} verified, {rejected} rejected (size/SHA-256 check).")
        return {"matched": matched, "rejected": rejected}

    def _quarantine_and_retry(self) -> None:
        cache_dir = self._work / "data" / "cache"
        for item in service.cache_status(self._work):
            if item["present"] and not item["verified"]:
                ing.quarantine(item["cid"], cache=cache_dir)
                self._bars[int(item["cid"])].setValue(0)
                self._byte_labels[int(item["cid"])].setText("—")
        self._start()

    def _cancel_or_close(self) -> None:
        if self._runner.is_running():
            self._runner.cancel()
        else:
            self._restore_private_mode()
            self.reject()

    def _on_busy(self, _busy: bool) -> None:
        self._sync_buttons()

    def _on_progress(self, msg: dict[str, Any]) -> None:
        if msg.get("kind") == "stage":
            self.stage_label.setText(f"{msg.get('stage')}/4 • {msg.get('message', '')}")
        elif msg.get("kind") == "download":
            cid = int(msg["cid"])
            done = int(msg["done"])
            total = msg.get("total")
            bar = self._bars.get(cid)
            blbl = self._byte_labels.get(cid)
            if bar is not None:
                if total and total > 0:
                    bar.setRange(0, 100)
                    bar.setValue(min(100, int(done * 100 / total)))
                else:
                    bar.setRange(0, 0)
            if blbl is not None:
                if total:
                    blbl.setText(f"{self._fmt_size(done)} / {self._fmt_size(int(total))}")
                else:
                    blbl.setText(self._fmt_size(done))

    def _on_done(self, task: str, result: dict[str, Any]) -> None:
        if task != "setup":
            return
        for bar in self._bars.values():
            bar.setRange(0, 100)
            bar.setValue(100)
        self._completed_folder = result.get("folder")
        self._restore_private_mode()
        self._disconnect()
        self.accept()

    def _on_failed(self, task: str, err: dict[str, Any]) -> None:
        if task != "setup":
            return
        self._restore_private_mode()
        kind = str(err.get("kind", "internal"))
        self._last_error_kind = kind
        if kind == "cancelled":
            self.stage_label.setText(tr(self._lang, "task_cancelled"))
            return
        if kind == "offline":
            text = tr(self._lang, "setup_offline_err")
        elif kind == "integrity":
            text = tr(self._lang, "setup_integrity_err")
            self.quarantine_btn.setVisible(True)
        else:
            text = f"{tr(self._lang, 'err_' + kind if kind in ('disk', 'input') else 'err_internal')}\n{err.get('message', '')}"
        self.error_label.setText(text)
        self.error_label.setVisible(True)
        self.start_btn.setText(tr(self._lang, "retry"))
        self.stage_label.setText("")

    def _disconnect(self) -> None:
        for sig, slot in (
            (self._runner.progress, self._on_progress),
            (self._runner.done, self._on_done),
            (self._runner.failed, self._on_failed),
            (self._runner.busy_changed, self._on_busy),
        ):
            try:
                sig.disconnect(slot)
            except TypeError:
                pass

    def closeEvent(self, event: Any) -> None:
        if self._runner.is_running():
            self._runner.cancel()
        self._restore_private_mode()
        self._disconnect()
        super().closeEvent(event)
