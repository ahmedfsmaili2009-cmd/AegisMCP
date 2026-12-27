"""Data & Scoring page: Custom Labelled (CSV/Zeek, async preview) + Offline Unlabelled Scoring."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, QTimer, QUrl
from PyQt6.QtGui import QDesktopServices, QDragEnterEvent, QDropEvent
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from aegis.behavior import how_to_get_logs_guide, sample_zeek_conn_log
from aegis.checklists import active_checklist_for_category, format_checklist_items
from aegis.custom_data import preview_file, resolve_unlabelled_source
from aegis.demo import sample_unlabelled_csv_text
from aegis.public_help import explain_unlabelled_locally
from aegis_app.i18n import safe_display, tr
from aegis_app.tasks import TaskRunner
from aegis_app.ui_kit.pyqt6_components import StudioButton


class _DropLineEdit(QLineEdit):
    """QLineEdit accepting local file or folder drag-and-drop."""

    def __init__(self, placeholder: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setPlaceholderText(placeholder)
        self.setAcceptDrops(True)

    def dragEnterEvent(self, event: QDragEnterEvent | None) -> None:
        if event is not None and event.mimeData() and event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent | None) -> None:
        if event is not None and event.mimeData() and event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls:
                local = urls[0].toLocalFile()
                if local:
                    self.setText(local)


class DataScoringPage(QWidget):
    """Unified page for Custom Labelled Private Training and Offline Unlabelled Scoring."""

    def __init__(
        self,
        *,
        work: Path,
        runner: TaskRunner,
        get_use_mcp: Callable[[], bool],
        lang: str = "en",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._work = Path(work)
        self._runner = runner
        self._get_use_mcp = get_use_mcp
        self._lang = lang
        self._last_score_html: str | None = None
        self._last_score_data: dict[str, Any] = {}
        self._last_behavior_data: dict[str, Any] = {}
        self._last_detected_group_cols: list[str] = []
        self._live_state_dict: dict[str, Any] | None = None
        self._live_source_key: tuple[str, str] | None = None
        self._monitor_timer = QTimer(self)
        self._monitor_timer.setInterval(2000)
        self._monitor_timer.timeout.connect(self._poll_live_file)
        self._busy_buttons: list[StudioButton] = []
        self._build_ui()

    @property
    def busy_buttons(self) -> list[StudioButton]:
        return list(self._busy_buttons)

    def clear_sensitive_state(self) -> None:
        """Clear local paths, column mappings, previews, and scored outputs when entering Public Help."""
        self.train_edit.clear()
        self.test_edit.clear()
        self.label_col_edit.clear()
        self.group_col_edit.clear()
        self.id_col_edit.clear()
        self.col_map_edit.clear()
        self.score_path_edit.clear()
        self.preview_box.clear()
        self.custom_err.clear()
        self.custom_err.setVisible(False)
        self.score_err.clear()
        self.score_err.setVisible(False)
        self.score_summary.clear()
        self.score_explain_box.clear()
        self.score_table.setRowCount(0)
        self._last_score_html = None
        self._last_score_data = {}
        self.score_open_btn.setEnabled(False)
        self.score_explain_btn.setEnabled(False)
        self.beh_conn_edit.clear()
        self.beh_sec_edit.clear()
        self.beh_err.clear()
        self.beh_err.setVisible(False)
        self.beh_priority_lbl.clear()
        self.beh_health_lbl.clear()
        self.beh_timeline.setRowCount(0)
        self.beh_detail_box.clear()
        self._last_behavior_data = {}
        self._last_detected_group_cols = []
        self.no_group_ack_chk.setChecked(False)
        self.reset_live_state()

    def reset_live_state(self) -> None:
        """Stop monitoring and discard bounded Live File cursor/schema/dedup state."""
        if self._monitor_timer.isActive():
            self._monitor_timer.stop()
        if hasattr(self, "beh_monitor_btn"):
            self.beh_monitor_btn.setText("Start Monitoring")
        self._live_state_dict = None
        self._live_source_key = None

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.title_lbl = QLabel(tr(self._lang, "nav_data"))
        self.title_lbl.setObjectName("PageTitle")
        lay.addWidget(self.title_lbl)

        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)

        # Tab 1: Custom Labelled
        custom_tab = QWidget()
        cl = QVBoxLayout(custom_tab)
        self.custom_intro = QLabel(tr(self._lang, "custom_intro"))
        self.custom_intro.setWordWrap(True)
        self.custom_intro.setObjectName("Muted")
        self.custom_intro.setTextFormat(Qt.TextFormat.PlainText)
        cl.addWidget(self.custom_intro)

        r1 = QHBoxLayout()
        self.train_edit = _DropLineEdit("Drag or browse training CSV / Zeek conn.log file or folder...")
        self.train_edit.setAccessibleName("Custom training file or folder path")
        self.train_edit.textChanged.connect(self._update_resolved_source)
        self.train_file_btn = StudioButton("File...", variant="secondary")
        self.train_file_btn.clicked.connect(lambda: self._pick_path(self.train_edit, folder=False))
        self.train_dir_btn = StudioButton("Folder...", variant="secondary")
        self.train_dir_btn.clicked.connect(lambda: self._pick_path(self.train_edit, folder=True))
        self.lbl_train = QLabel("Train:")
        r1.addWidget(self.lbl_train)
        r1.addWidget(self.train_edit, 1)
        r1.addWidget(self.train_file_btn)
        r1.addWidget(self.train_dir_btn)
        cl.addLayout(r1)

        r2 = QHBoxLayout()
        self.test_edit = _DropLineEdit("Optional separate test CSV / Zeek file or folder...")
        self.test_edit.setAccessibleName("Optional separate test path")
        self.test_file_btn = StudioButton("File...", variant="secondary")
        self.test_file_btn.clicked.connect(lambda: self._pick_path(self.test_edit, folder=False))
        self.test_dir_btn = StudioButton("Folder...", variant="secondary")
        self.test_dir_btn.clicked.connect(lambda: self._pick_path(self.test_edit, folder=True))
        self.lbl_test = QLabel("Test:")
        r2.addWidget(self.lbl_test)
        r2.addWidget(self.test_edit, 1)
        r2.addWidget(self.test_file_btn)
        r2.addWidget(self.test_dir_btn)
        cl.addLayout(r2)

        r3 = QHBoxLayout()
        self.label_col_edit = QLineEdit()
        self.label_col_edit.setPlaceholderText("label (auto)")
        self.label_col_edit.setAccessibleName("Label column name")
        self.group_col_edit = QLineEdit()
        self.group_col_edit.setPlaceholderText("optional group column")
        self.group_col_edit.setAccessibleName("Group split column name")
        self.id_col_edit = QLineEdit()
        self.id_col_edit.setPlaceholderText("optional uid/id column")
        self.id_col_edit.setAccessibleName("Record ID column name")
        self.col_map_edit = QLineEdit()
        self.col_map_edit.setPlaceholderText("optional map: feat=col,...")
        self.col_map_edit.setAccessibleName("Optional column mapping")
        self.lbl_label_col = QLabel("Label col:")
        self.lbl_group_col = QLabel("Group col:")
        self.lbl_id_col = QLabel("ID col:")
        self.lbl_map_col = QLabel("Map:")
        r3.addWidget(self.lbl_label_col)
        r3.addWidget(self.label_col_edit)
        r3.addWidget(self.lbl_group_col)
        r3.addWidget(self.group_col_edit)
        r3.addWidget(self.lbl_id_col)
        r3.addWidget(self.id_col_edit)
        r3.addWidget(self.lbl_map_col)
        r3.addWidget(self.col_map_edit)
        cl.addLayout(r3)

        r4 = QHBoxLayout()
        self.preview_btn = StudioButton(tr(self._lang, "custom_preview"), variant="secondary")
        self.preview_btn.clicked.connect(self._preview_custom)
        self.template_btn = StudioButton(tr(self._lang, "custom_template"), variant="secondary")
        self.template_btn.clicked.connect(self._save_labelled_template)
        self.no_group_ack_chk = QCheckBox("Rows are independent (no grouping)")
        self.no_group_ack_chk.setAccessibleName("Acknowledge rows are independent with no grouping")
        self.custom_run_btn = StudioButton(tr(self._lang, "custom_run"), variant="primary")
        self.custom_run_btn.clicked.connect(self._run_custom)
        self._busy_buttons.extend([self.preview_btn, self.custom_run_btn])
        r4.addWidget(self.preview_btn)
        r4.addWidget(self.template_btn)
        r4.addWidget(self.no_group_ack_chk)
        r4.addWidget(self.custom_run_btn)
        r4.addStretch()
        cl.addLayout(r4)

        self.custom_err = QLabel("")
        self.custom_err.setObjectName("ErrorText")
        self.custom_err.setWordWrap(True)
        self.custom_err.setTextFormat(Qt.TextFormat.PlainText)
        self.custom_err.setVisible(False)
        cl.addWidget(self.custom_err)

        self.preview_box = QPlainTextEdit()
        self.preview_box.setReadOnly(True)
        self.preview_box.setAccessibleName("Custom dataset preview and SHA-256")
        cl.addWidget(self.preview_box, 1)
        self.tabs.addTab(custom_tab, tr(self._lang, "data_tab_custom"))

        # Tab 2: Unlabelled Scoring
        score_tab = QWidget()
        sl = QVBoxLayout(score_tab)
        self.score_intro = QLabel(tr(self._lang, "score_intro"))
        self.score_intro.setWordWrap(True)
        self.score_intro.setObjectName("Muted")
        self.score_intro.setTextFormat(Qt.TextFormat.PlainText)
        sl.addWidget(self.score_intro)

        s1 = QHBoxLayout()
        self.score_path_edit = _DropLineEdit("Drag or browse unlabelled 8-column CSV...")
        self.score_path_edit.setAccessibleName("Unlabelled CSV path")
        self.score_browse_btn = StudioButton(tr(self._lang, "browse"), variant="secondary")
        self.score_browse_btn.clicked.connect(lambda: self._pick_path(self.score_path_edit, folder=False))
        self.score_sample_btn = StudioButton(tr(self._lang, "score_sample"), variant="secondary")
        self.score_sample_btn.clicked.connect(self._save_sample_csv)
        s1.addWidget(self.score_path_edit, 1)
        s1.addWidget(self.score_browse_btn)
        s1.addWidget(self.score_sample_btn)
        sl.addLayout(s1)

        s2 = QHBoxLayout()
        self.score_source_combo = QComboBox()
        self.score_source_combo.setAccessibleName("Offline training source selector")
        self.score_source_combo.addItem("Auto (IoT-23 cache if present, else Bundled Demo)", "auto")
        self.score_source_combo.addItem("Bundled Synthetic Demo (Offline)", "demo")
        self.score_source_combo.addItem("Verified IoT-23 Reference Cache", "reference")
        self.score_source_combo.addItem("Custom Labelled Training File (Tab 1)", "custom")
        self.score_source_combo.currentIndexChanged.connect(self._update_resolved_source)
        self.score_run_btn = StudioButton(tr(self._lang, "score_run"), variant="primary")
        self.score_run_btn.clicked.connect(self._run_score)
        self.score_explain_btn = StudioButton(tr(self._lang, "explain_local"), variant="secondary")
        self.score_explain_btn.setEnabled(False)
        self.score_explain_btn.clicked.connect(self._explain_selected_score_row)
        self.score_open_btn = StudioButton(tr(self._lang, "score_open_html"), variant="secondary")
        self.score_open_btn.setEnabled(False)
        self.score_open_btn.clicked.connect(self._open_score_html)
        self._busy_buttons.append(self.score_run_btn)
        self.lbl_src = QLabel("Training source:")
        s2.addWidget(self.lbl_src)
        s2.addWidget(self.score_source_combo, 1)
        s2.addWidget(self.score_run_btn)
        s2.addWidget(self.score_explain_btn)
        s2.addWidget(self.score_open_btn)
        sl.addLayout(s2)

        self.resolved_source_lbl = QLabel("")
        self.resolved_source_lbl.setObjectName("BannerText")
        self.resolved_source_lbl.setTextFormat(Qt.TextFormat.PlainText)
        sl.addWidget(self.resolved_source_lbl)

        self.score_err = QLabel("")
        self.score_err.setObjectName("ErrorText")
        self.score_err.setWordWrap(True)
        self.score_err.setTextFormat(Qt.TextFormat.PlainText)
        self.score_err.setVisible(False)
        sl.addWidget(self.score_err)

        self.score_summary = QLabel("")
        self.score_summary.setObjectName("Muted")
        self.score_summary.setTextFormat(Qt.TextFormat.PlainText)
        sl.addWidget(self.score_summary)

        self.score_table = QTableWidget(0, 4)
        self.score_table.setHorizontalHeaderLabels(["ID", "LR Rank", "RF Rank", "MLP Rank"])
        self.score_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.score_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.score_table.setAccessibleName("Unlabelled top-50 triage table")
        hh = self.score_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        sl.addWidget(self.score_table, 1)

        self.score_explain_box = QPlainTextEdit()
        self.score_explain_box.setReadOnly(True)
        self.score_explain_box.setMaximumHeight(92)
        self.score_explain_box.setAccessibleName("Rank-only local explanation")
        sl.addWidget(self.score_explain_box)
        self.tabs.addTab(score_tab, tr(self._lang, "data_tab_unlabelled"))

        # Tab 3: Local Behavior & Visibility (Offline)
        beh_tab = QWidget()
        bl = QVBoxLayout(beh_tab)
        self.beh_intro = QLabel(tr(self._lang, "beh_intro"))
        self.beh_intro.setWordWrap(True)
        self.beh_intro.setObjectName("Muted")
        self.beh_intro.setTextFormat(Qt.TextFormat.PlainText)
        bl.addWidget(self.beh_intro)

        b1 = QHBoxLayout()
        self.beh_mode_combo = QComboBox()
        self.beh_mode_combo.setAccessibleName("Behavior source mode")
        self.beh_mode_combo.addItem("Static", "Static")
        self.beh_mode_combo.addItem("Live File", "Live File")
        self.beh_mode_combo.addItem("Replay", "Replay")
        self.beh_mode_combo.currentIndexChanged.connect(self._on_behavior_source_changed)
        self.beh_conn_edit = _DropLineEdit("Authorized Zeek conn.log TSV (with #fields)...")
        self.beh_conn_edit.setAccessibleName("Zeek conn.log path")
        self.beh_conn_edit.textChanged.connect(self._on_behavior_source_changed)
        self.beh_conn_btn = StudioButton(tr(self._lang, "browse"), variant="secondary")
        self.beh_conn_btn.clicked.connect(lambda _c: self._pick_path(self.beh_conn_edit, folder=False))
        self.beh_guide_btn = StudioButton(tr(self._lang, "beh_guide"), variant="secondary")
        self.beh_guide_btn.clicked.connect(self._show_logs_guide)
        b1.addWidget(self.beh_mode_combo)
        b1.addWidget(self.beh_conn_edit, 1)
        b1.addWidget(self.beh_conn_btn)
        b1.addWidget(self.beh_guide_btn)
        bl.addLayout(b1)

        b2 = QHBoxLayout()
        self.beh_sec_edit = _DropLineEdit("Optional capture_loss.log or independent firewall CSV/TSV...")
        self.beh_sec_edit.setAccessibleName("Optional secondary telemetry path")
        self.beh_sec_btn = StudioButton(tr(self._lang, "browse"), variant="secondary")
        self.beh_sec_btn.clicked.connect(lambda _c: self._pick_path(self.beh_sec_edit, folder=False))
        self.beh_run_btn = StudioButton(tr(self._lang, "beh_analyze"), variant="primary")
        self.beh_run_btn.setAccessibleName("Refresh behavior analysis incrementally")
        self.beh_run_btn.clicked.connect(self._run_behavior)
        self.beh_monitor_btn = StudioButton("Start Monitoring", variant="secondary")
        self.beh_monitor_btn.setAccessibleName("Start or stop continuous live file monitoring")
        self.beh_monitor_btn.clicked.connect(self._toggle_live_monitoring)
        self.beh_reset_btn = StudioButton("Reset Live State", variant="secondary")
        self.beh_reset_btn.setAccessibleName("Reset incremental live file state")
        self.beh_reset_btn.clicked.connect(self.reset_live_state)
        self._busy_buttons.append(self.beh_run_btn)
        b2.addWidget(self.beh_sec_edit, 1)
        b2.addWidget(self.beh_sec_btn)
        b2.addWidget(self.beh_run_btn)
        b2.addWidget(self.beh_monitor_btn)
        b2.addWidget(self.beh_reset_btn)
        bl.addLayout(b2)

        badges = QHBoxLayout()
        self.beh_priority_lbl = QLabel("")
        self.beh_priority_lbl.setObjectName("BannerText")
        self.beh_priority_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.beh_health_lbl = QLabel("")
        self.beh_health_lbl.setObjectName("Muted")
        self.beh_health_lbl.setTextFormat(Qt.TextFormat.PlainText)
        badges.addWidget(self.beh_priority_lbl, 1)
        badges.addWidget(self.beh_health_lbl, 2)
        bl.addLayout(badges)

        self.beh_err = QLabel("")
        self.beh_err.setObjectName("ErrorText")
        self.beh_err.setWordWrap(True)
        self.beh_err.setTextFormat(Qt.TextFormat.PlainText)
        self.beh_err.setVisible(False)
        bl.addWidget(self.beh_err)

        self.beh_timeline = QTableWidget(0, 7)
        self.beh_timeline.setHorizontalHeaderLabels(
            ["UTC Time", "Source Health", "Device", "Peer", "Service", "Reason / Signal", "Next Check"]
        )
        self.beh_timeline.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.beh_timeline.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.beh_timeline.setAccessibleName("Behavioral evidence timeline")
        self.beh_timeline.itemSelectionChanged.connect(self._show_selected_behavior_detail)
        bhh = self.beh_timeline.horizontalHeader()
        if bhh is not None:
            bhh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        bl.addWidget(self.beh_timeline, 1)

        self.beh_detail_box = QPlainTextEdit()
        self.beh_detail_box.setReadOnly(True)
        self.beh_detail_box.setMaximumHeight(112)
        self.beh_detail_box.setAccessibleName("Behavior finding detail and analyst checklist")
        bl.addWidget(self.beh_detail_box)

        self.tabs.addTab(beh_tab, tr(self._lang, "data_tab_behavior"))
        self._update_resolved_source()

    def set_lang(self, _lang: str = "en") -> None:
        self._lang = "en"
        self.title_lbl.setText(tr("en", "nav_data"))
        self.tabs.setTabText(0, tr("en", "data_tab_custom"))
        self.tabs.setTabText(1, tr("en", "data_tab_unlabelled"))
        self.tabs.setTabText(2, tr("en", "data_tab_behavior"))
        self.beh_intro.setText(tr("en", "beh_intro"))
        self.beh_run_btn.setText(tr("en", "beh_analyze"))
        self.beh_guide_btn.setText(tr("en", "beh_guide"))
        self.beh_conn_btn.setText(tr("en", "browse"))
        self.beh_sec_btn.setText(tr("en", "browse"))
        self.beh_timeline.setHorizontalHeaderLabels(
            ["UTC Time", "Source Health", "Device", "Peer", "Service", "Reason / Signal", "Next Check"]
        )
        self.custom_intro.setText(tr("en", "custom_intro"))
        self.preview_btn.setText(tr("en", "custom_preview"))
        self.template_btn.setText(tr("en", "custom_template"))
        self.custom_run_btn.setText(tr("en", "custom_run"))
        self.score_intro.setText(tr("en", "score_intro"))
        self.score_sample_btn.setText(tr("en", "score_sample"))
        self.score_run_btn.setText(tr("en", "score_run"))
        self.score_explain_btn.setText(tr("en", "explain_local"))
        self.score_open_btn.setText(tr("en", "score_open_html"))
        self.lbl_train.setText("Train:")
        self.lbl_test.setText("Test:")
        self.lbl_label_col.setText("Label col:")
        self.lbl_group_col.setText("Group col:")
        self.lbl_id_col.setText("ID col:")
        self.lbl_map_col.setText("Map:")
        self.lbl_src.setText("Training source:")
        self.train_file_btn.setText("File...")
        self.train_dir_btn.setText("Folder...")
        self.test_file_btn.setText("File...")
        self.test_dir_btn.setText("Folder...")
        self.score_browse_btn.setText(tr("en", "browse"))
        self.score_source_combo.setItemText(0, "Auto (IoT-23 cache if present, else Bundled Demo)")
        self.score_source_combo.setItemText(1, "Bundled Synthetic Demo (Offline)")
        self.score_source_combo.setItemText(2, "Verified IoT-23 Reference Cache")
        self.score_source_combo.setItemText(3, "Custom Labelled Training File (Tab 1)")
        self.score_table.setHorizontalHeaderLabels(["ID", "LR Rank", "RF Rank", "MLP Rank"])
        self._update_resolved_source()

    def _update_resolved_source(self) -> None:
        try:
            src = str(self.score_source_combo.currentData() or "auto")
            info = resolve_unlabelled_source(
                source=src,
                custom_train_path=self.train_edit.text().strip() or None,
                work=self._work,
            )
            self.resolved_source_lbl.setText(f"Resolved offline training source: {safe_display(info['label'])}")
        except (ValueError, OSError) as exc:
            self.resolved_source_lbl.setText(str(exc))

    def _parse_column_map(self) -> dict[str, str] | None:
        raw = self.col_map_edit.text().strip()
        if not raw:
            return None
        mapping: dict[str, str] = {}
        for item in raw.split(","):
            if "=" not in item:
                continue
            k, v = item.split("=", 1)
            if k.strip() and v.strip():
                mapping[k.strip()] = v.strip()
        return mapping or None

    def _save_labelled_template(self) -> None:
        out, _ = QFileDialog.getSaveFileName(self, tr(self._lang, "custom_template"), "labelled_template.csv", "CSV (*.csv)")
        if not out:
            return
        sample_unlab = sample_unlabelled_csv_text(12).splitlines()
        hdr = "uid," + sample_unlab[0] + ",group,label"
        rows = [hdr]
        for i, line in enumerate(sample_unlab[1:], start=1):
            lbl = "Malicious" if i % 2 == 0 else "Benign"
            rows.append(f"FLOW-{i:04d},{line},G{(i - 1) // 4},{lbl}")
        Path(out).write_text("\n".join(rows) + "\n", encoding="utf-8")
        self.train_edit.setText(out)

    def _pick_path(self, target: QLineEdit, *, folder: bool) -> None:
        if folder:
            path = QFileDialog.getExistingDirectory(self, "Select Folder", str(self._work))
        else:
            path, _ = QFileDialog.getOpenFileName(
                self, "Select File", str(self._work), "Telemetry (*.csv *.log *.labeled *.tsv);;All (*.*)"
            )
        if path:
            target.setText(path)

    def _preview_custom(self) -> None:
        self.custom_err.setVisible(False)
        p = self.train_edit.text().strip()
        if not p:
            self.custom_err.setText("Select a training CSV or Zeek log file/folder first.")
            self.custom_err.setVisible(True)
            return
        self.preview_box.setPlainText("Computing bounded preview and SHA-256 off the UI thread...")
        self._runner.start("preview_custom", work=str(self._work), path=p, max_rows=5)

    def display_preview_result(self, info: dict[str, Any]) -> None:
        det_groups = list(info.get("detected_group_cols") or [])
        self._last_detected_group_cols = det_groups
        applied_grp = self.group_col_edit.text().strip() or "none (choice required before training)"
        lines = [
            f"Format: {info.get('format')} | Origin: {info.get('origin')} (LOCAL ONLY)",
            f"Files: {', '.join(safe_display(f) for f in info.get('files', []))}",
            f"Detected columns - label: {safe_display(info.get('detected_label') or 'none')}, id: {safe_display(info.get('detected_id') or 'none')}",
            f"Detected group columns: {', '.join(safe_display(g) for g in det_groups) or 'none'} | Applied group_col: {safe_display(applied_grp)}",
            "SHA-256 Fingerprints:",
        ]
        for fname, dig in (info.get("sha256") or {}).items():
            lines.append(f"  {safe_display(fname)}: {dig}")
        cols = info.get("columns") or []
        lines.append(f"Columns ({len(cols)}): {', '.join(safe_display(c) for c in cols)}")
        lines.append("First rows:")
        for row in info.get("sample_rows") or []:
            lines.append("  " + ", ".join(safe_display(v) for v in row[:10]))
        self.preview_box.setPlainText("\n".join(lines))
        if not self.label_col_edit.text().strip() and info.get("detected_label"):
            self.label_col_edit.setPlaceholderText(f"{safe_display(info['detected_label'])} (auto)")
        if not self.id_col_edit.text().strip() and info.get("detected_id"):
            self.id_col_edit.setPlaceholderText(f"{safe_display(info['detected_id'])} (auto)")

    def _run_custom(self) -> None:
        self.custom_err.setVisible(False)
        tr_path = self.train_edit.text().strip()
        if not tr_path:
            self.custom_err.setText("Select a training CSV or Zeek log file/folder first.")
            self.custom_err.setVisible(True)
            return
        group_val = self.group_col_edit.text().strip() or None
        detected = list(self._last_detected_group_cols)
        if not detected:
            try:
                detected = list(preview_file(tr_path, max_rows=1).get("detected_group_cols") or [])
                self._last_detected_group_cols = detected
            except (OSError, ValueError):
                detected = []
        if detected and not group_val and not self.no_group_ack_chk.isChecked():
            names = ", ".join(safe_display(c) for c in detected)
            self.custom_err.setText(
                f"Grouping decision required: detected group column(s) [{names}]. "
                "Enter a group column name for a disjoint split, or check 'Rows are independent (no grouping)'."
            )
            self.custom_err.setVisible(True)
            return
        self._runner.start(
            "custom_labelled",
            work=str(self._work),
            train_path=tr_path,
            test_path=self.test_edit.text().strip() or None,
            label_col=self.label_col_edit.text().strip() or None,
            group_col=group_val,
            id_col=self.id_col_edit.text().strip() or None,
            column_map=self._parse_column_map(),
            use_mcp=self._get_use_mcp(),
        )

    def show_custom_error(self, msg: str) -> None:
        self.custom_err.setText(msg)
        self.custom_err.setVisible(True)

    def _save_sample_csv(self) -> None:
        out, _ = QFileDialog.getSaveFileName(self, tr(self._lang, "score_sample"), "sample_unlabelled.csv", "CSV (*.csv)")
        if out:
            Path(out).write_text(sample_unlabelled_csv_text(25), encoding="utf-8")
            self.score_path_edit.setText(out)

    def _run_score(self) -> None:
        self.score_err.setVisible(False)
        path_str = self.score_path_edit.text().strip()
        if not path_str:
            self.score_err.setText("Select an unlabelled 8-column CSV file (or click Save Sample CSV).")
            self.score_err.setVisible(True)
            return
        src = str(self.score_source_combo.currentData())
        self._runner.start(
            "score_offline",
            work=str(self._work),
            path=path_str,
            source=src,
            custom_train_path=self.train_edit.text().strip() or None,
            label_col=self.label_col_edit.text().strip() or None,
            group_col=self.group_col_edit.text().strip() or None,
            id_col=self.id_col_edit.text().strip() or None,
            column_map=self._parse_column_map(),
        )

    def show_score_error(self, msg: str) -> None:
        self.score_err.setText(msg)
        self.score_err.setVisible(True)

    def display_score_result(self, result: dict[str, Any]) -> None:
        self._last_score_html = result.get("html_path")
        self._last_score_data = result
        self.score_open_btn.setEnabled(bool(self._last_score_html))
        ranks_map = result.get("ranks", {})
        ids = result.get("ids", [])
        rf = ranks_map.get("RF", [])
        order = sorted(range(len(rf)), key=lambda i: rf[i])[:50]
        self.score_summary.setText(
            tr(
                self._lang,
                "score_top50",
                shown=len(order),
                n=result.get("n", len(rf)),
                src=result.get("source_label", result.get("source", "")),
            )
            + " | Privacy Receipt: LOCAL_ONLY · transport=not_attempted"
        )
        self.score_table.setRowCount(len(order))
        for r_i, idx in enumerate(order):
            rid = ids[idx] if idx < len(ids) else f"U{idx + 1:05d}"
            self.score_table.setItem(r_i, 0, QTableWidgetItem(str(rid)))
            self.score_table.setItem(r_i, 1, QTableWidgetItem(str(ranks_map["LR"][idx])))
            self.score_table.setItem(r_i, 2, QTableWidgetItem(str(ranks_map["RF"][idx])))
            self.score_table.setItem(r_i, 3, QTableWidgetItem(str(ranks_map["MLP"][idx])))
        self.score_explain_btn.setEnabled(len(order) > 0)
        if order:
            self.score_table.selectRow(0)
            self._explain_selected_score_row()

    def _explain_selected_score_row(self) -> None:
        row_i = self.score_table.currentRow()
        if row_i < 0:
            return
        fid_item = self.score_table.item(row_i, 0)
        lr_item = self.score_table.item(row_i, 1)
        rf_item = self.score_table.item(row_i, 2)
        mlp_item = self.score_table.item(row_i, 3)
        if not (fid_item and lr_item and rf_item and mlp_item):
            return
        info = explain_unlabelled_locally(
            flow_id=fid_item.text(),
            ranks={"LR": int(lr_item.text()), "RF": int(rf_item.text()), "MLP": int(mlp_item.text())},
            total_rows=int(self._last_score_data.get("n", self.score_table.rowCount())),
            lang=self._lang,
        )
        self.score_explain_box.setPlainText(info["text"])

    def _open_score_html(self) -> None:
        if self._last_score_html:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(self._last_score_html).resolve())))

    def _show_logs_guide(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle(tr(self._lang, "beh_guide"))
        dlg.setMinimumWidth(560)
        gl = QVBoxLayout(dlg)
        txt = QPlainTextEdit()
        txt.setReadOnly(True)
        txt.setPlainText(how_to_get_logs_guide(self._lang) + "\n\nSample Zeek conn.log:\n" + sample_zeek_conn_log())
        gl.addWidget(txt)
        row = QHBoxLayout()
        save_btn = StudioButton(tr(self._lang, "beh_save_sample"), variant="primary")
        save_btn.clicked.connect(lambda _c: self._save_sample_zeek(dlg))
        close_btn = StudioButton(tr(self._lang, "close"), variant="secondary")
        close_btn.clicked.connect(dlg.accept)
        row.addWidget(save_btn)
        row.addStretch()
        row.addWidget(close_btn)
        gl.addLayout(row)
        dlg.exec()

    def _save_sample_zeek(self, parent_dlg: QDialog) -> None:
        out, _ = QFileDialog.getSaveFileName(parent_dlg, tr(self._lang, "beh_save_sample"), "sample_conn.log", "Zeek Log (*.log *.tsv)")
        if out:
            Path(out).write_text(sample_zeek_conn_log(), encoding="utf-8")
            self.beh_conn_edit.setText(out)

    def _on_behavior_source_changed(self) -> None:
        key = (str(self.beh_mode_combo.currentData() or "Static"), self.beh_conn_edit.text().strip())
        if self._live_source_key is not None and key != self._live_source_key:
            self.reset_live_state()

    def _toggle_live_monitoring(self) -> None:
        if self._monitor_timer.isActive():
            self._monitor_timer.stop()
            self.beh_monitor_btn.setText("Start Monitoring")
            return
        if str(self.beh_mode_combo.currentData() or "Static") != "Live File":
            self.beh_mode_combo.setCurrentIndex(1)
        if not self.beh_conn_edit.text().strip():
            self.beh_err.setText("Select an authorized Zeek conn.log file before starting live monitoring.")
            self.beh_err.setVisible(True)
            return
        self.beh_monitor_btn.setText("Stop Monitoring")
        self._monitor_timer.start()
        self._run_behavior()

    def _poll_live_file(self) -> None:
        if self._runner.is_running():
            return
        if str(self.beh_mode_combo.currentData() or "Static") != "Live File":
            self.reset_live_state()
            return
        self._run_behavior()

    def _run_behavior(self) -> None:
        self.beh_err.setVisible(False)
        mode = str(self.beh_mode_combo.currentData() or "Static")
        conn_path = self.beh_conn_edit.text().strip() or None
        if mode != "Replay" and not conn_path:
            self.beh_err.setText("Select an authorized Zeek conn.log file (or switch mode to Replay).")
            self.beh_err.setVisible(True)
            return
        key = (mode, conn_path or "")
        if self._live_source_key != key:
            self._live_state_dict = None
            self._live_source_key = key
        self._runner.start(
            "behavior_analyze",
            work=str(self._work),
            conn_log_path=conn_path,
            source_mode=mode,
            secondary_path=self.beh_sec_edit.text().strip() or None,
            live_state_dict=self._live_state_dict if mode == "Live File" else None,
        )

    def show_behavior_error(self, msg: str) -> None:
        self.beh_err.setText(safe_display(msg))
        self.beh_err.setVisible(True)

    def display_behavior_result(self, result: dict[str, Any]) -> None:
        self._last_behavior_data = result
        if result.get("source_mode") == "Live File" and isinstance(result.get("live_state_dict"), dict):
            self._live_state_dict = result["live_state_dict"]
        self.beh_err.setVisible(False)
        mode = result.get("source_mode", "Static")
        bp = result.get("behavior_priority", "unavailable")
        eq = result.get("evidence_quality", "insufficient")
        ev_n = result.get("event_count", 0)
        new_n = result.get("new_event_count", ev_n)
        pa_eps = result.get("parse_plus_analysis_events_per_sec", result.get("events_per_sec", 0.0))
        an_eps = result.get("analysis_only_events_per_sec", result.get("events_per_sec", 0.0))
        self.beh_priority_lbl.setText(
            f"Behavior Priority: {bp} | Mode: {mode} | Exploratory (separate from frozen models)"
        )
        cor = result.get("corroboration") or {}
        sh = result.get("sensor_health") or {}
        rot = " | ROTATION DETECTED" if sh.get("rotation_detected") else ""
        self.beh_health_lbl.setText(
            f"Evidence Quality: {eq} | New: {new_n} / Total: {ev_n} "
            f"(parse+analyze: {pa_eps:.0f}/s, analyze: {an_eps:.0f}/s) | "
            f"Dup: {sh.get('duplicate_records', 0)} | OOO: {sh.get('out_of_order_records', 0)} | "
            f"ClockUnc: {sh.get('clock_uncertainty_count', 0)} | Corrob: {cor.get('status', 'unavailable')}{rot}"
        )
        timeline = result.get("timeline") or []
        self.beh_timeline.setRowCount(len(timeline))
        for i, row in enumerate(timeline):
            for c, key in enumerate(("ts_utc", "source_health", "device_alias", "peer_alias", "service", "reason", "next_check")):
                self.beh_timeline.setItem(i, c, QTableWidgetItem(str(row.get(key, ""))))
        if timeline:
            self.beh_timeline.selectRow(0)
            self._show_selected_behavior_detail()
        else:
            self.beh_detail_box.setPlainText(
                f"Timing check: {result.get('timing_check')} | Unseen-peer check: {result.get('unseen_peer_check')}\n"
                f"{result.get('completeness_note', '')}\n{result.get('disclaimer', '')}"
            )

    def _show_selected_behavior_detail(self) -> None:
        findings = self._last_behavior_data.get("findings") or []
        idx = self.beh_timeline.currentRow()
        if not (0 <= idx < len(findings)):
            return
        f = findings[idx]
        chk_ids, chk_src = active_checklist_for_category(str(f.get("category", "periodic_recurrence")), self._work)
        chk_lines = format_checklist_items(str(f.get("category", "")), chk_ids, self._lang)
        lines = [
            f"Window: {f.get('observation_window')} | Sample size: {f.get('sample_size')} | Baseline rule: {f.get('baseline_rule', 'prior_window_only')} ({f.get('baseline_summary')})",
            f"Timing stats: mean gap={f.get('mean_gap_s')}s | gap range={f.get('min_gap_s')}..{f.get('max_gap_s')}s (span={f.get('gap_range_s')}s) | CV={f.get('gap_cv')} ({f.get('cv_definition', 'population_std / mean')})",
            f"Priority ({f.get('priority')}) is separate from Evidence Quality ({self._last_behavior_data.get('evidence_quality')}). Benign controls: {'; '.join(f.get('plausible_benign_reasons') or [])}",
            f"Next check (tied to signal): {f.get('next_verification_step')} (requires corroboration; auto_block=False)",
            f"[Generic Analyst Checklist — {chk_src}]: " + " | ".join(chk_lines),
            str(self._last_behavior_data.get("completeness_note", "")),
        ]
        self.beh_detail_box.setPlainText("\n".join(lines))
