"""Main PyQt6 desktop window for AegisMCP v1.2.3 (English LTR default, optional Arabic RTL)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from PyQt6.QtCore import (
    QAbstractTableModel,
    QEasingCurve,
    QModelIndex,
    QPointF,
    QPropertyAnimation,
    Qt,
    QTimer,
    QUrl,
)
from PyQt6.QtGui import (
    QColor,
    QDesktopServices,
    QKeySequence,
    QPainter,
    QPainterPath,
    QPen,
    QPolygonF,
    QShortcut,
)
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from aegis import __version__ as CORE_VERSION
from aegis import service
from aegis.common import ROOT, WORK
from aegis.logs import log_path
from aegis.privacy import SessionMode, SessionState, prune_audit
from aegis.public_help import explain_row_locally
from aegis_app import __version__ as APP_VERSION
from aegis_app.charts import BarChart, ImportanceChart, RocChart
from aegis_app.connections_page import McpConnectionsWidget, ProvidersSettingsWidget
from aegis_app.data_page import DataScoringPage
from aegis_app.i18n import safe_display, tr, workflow_scope_label
from aegis_app.privacy_page import PrivacyHelpPage
from aegis_app.settings import AppSettings, load_settings, save_settings
from aegis_app.setup_dialog import SetupDialog
from aegis_app.tasks import TaskRunner
from aegis_app.theme import AegisTheme, resolve_theme
from aegis_app.ui_kit.pyqt6_components import (
    StudioButton,
    StudioCard,
    StudioStateView,
    set_layout_direction,
)

RESULT_COLUMNS = (
    ("capture", "col_capture"),
    ("variant", "col_variant"),
    ("model", "col_model"),
    ("budget", "col_budget"),
    ("H", "col_hits"),
    ("P", "col_p"),
    ("precision", "col_precision"),
    ("recall", "col_recall"),
    ("f1", "col_f1"),
    ("auc", "col_auc"),
    ("capacity", "col_cap"),
    ("ranking", "col_rank"),
    ("delta_hits", "col_delta"),
    ("tied", "col_tied"),
)


class _ShieldBadge(QWidget):
    """Subtle layered vector shield drawn via QPainter (CPU-only, zero animation loops)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(40, 44)
        self._accent = QColor("#0369a1")
        self._inner = QColor("#0f766e")
        self.setAccessibleName("AegisMCP shield emblem")

    def set_colors(self, accent_hex: str, inner_hex: str) -> None:
        self._accent = QColor(accent_hex)
        self._inner = QColor(inner_hex)
        self.update()

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        outer = QPolygonF([
            QPointF(20, 2), QPointF(36, 8), QPointF(34, 24), QPointF(20, 41), QPointF(6, 24), QPointF(4, 8),
        ])
        fill_outer = QColor(self._accent)
        fill_outer.setAlpha(42)
        p.setBrush(fill_outer)
        p.setPen(QPen(self._accent, 1.8))
        p.drawPolygon(outer)
        inner = QPolygonF([
            QPointF(20, 8), QPointF(30, 12.5), QPointF(28.5, 23), QPointF(20, 34), QPointF(11.5, 23), QPointF(10, 12.5),
        ])
        fill_inner = QColor(self._inner)
        fill_inner.setAlpha(60)
        p.setBrush(fill_inner)
        p.setPen(QPen(self._inner, 1.3))
        p.drawPolygon(inner)
        path = QPainterPath()
        path.moveTo(15.5, 21.5)
        path.lineTo(18.8, 25.0)
        path.lineTo(25.2, 17.5)
        p.setPen(QPen(self._accent, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(path)


class ResultsTableModel(QAbstractTableModel):
    """Typed table model for AegisMCP study rows (48 reference/demo or actual custom count)."""

    def __init__(self, lang: str = "en", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._lang = lang
        self._workflow = "reference"
        self._rows: list[dict[str, Any]] = []

    def set_workflow(self, workflow: str) -> None:
        self._workflow = workflow

    def set_lang(self, lang: str) -> None:
        self._lang = lang
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, len(RESULT_COLUMNS) - 1)

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def rowCount(self, _parent: QModelIndex | None = None) -> int:
        return len(self._rows)

    def columnCount(self, _parent: QModelIndex | None = None) -> int:
        return len(RESULT_COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return tr(self._lang, RESULT_COLUMNS[section][1])
        return str(section + 1)

    def row_at(self, idx: int) -> dict[str, Any] | None:
        if 0 <= idx < len(self._rows):
            return self._rows[idx]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        key = RESULT_COLUMNS[index.column()][0]
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return int(Qt.AlignmentFlag.AlignCenter)
        if role == Qt.ItemDataRole.DisplayRole:
            val = row.get(key)
            if val is None:
                return "—"
            if key == "capture":
                return workflow_scope_label(self._workflow, val, self._lang)
            if key == "variant":
                return tr(self._lang, "variant_original" if val == "original" else "variant_masked")
            if isinstance(val, float):
                return f"{val:.4f}" if key != "auc" else f"{val:.6f}"
            if key == "delta_hits" and isinstance(val, int):
                return f"\u200e{val:+d}\u200e"
            return str(val)
        return None


def _make_btn(text: str, slot: Any, variant: str = "secondary") -> StudioButton:
    btn = StudioButton(text, variant=variant)  # type: ignore[arg-type]
    btn.clicked.connect(slot)
    btn.setAccessibleName(text)
    return btn


class MainWindow(QMainWindow):
    """Primary desktop window hosting all 9 real, tested AegisMCP v1.2.1 views."""

    def __init__(self, work: Path = WORK, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._work = Path(work)
        self._settings: AppSettings = load_settings(self._work)
        self._lang = self._settings.language
        self._theme_engine = AegisTheme()
        self._runner = TaskRunner(self)
        self._session_state = SessionState(mode=SessionMode.PRIVATE_OFFLINE)
        self._sync_integration_flags()
        self._pending_mode: SessionMode | None = None
        self._transition_ticks = 0
        self._nav_anim: QPropertyAnimation | None = None
        self._runs: list[dict[str, Any]] = []
        self._current_run: dict[str, Any] | None = None
        self._current_folder: Path | None = None
        self._current_workflow: str = ""
        self._blind_queue: dict[str, Any] | None = None
        self._blind_decisions: dict[str, str] = {}
        self._blind_revealed: dict[str, Any] | None = None
        self._blind_snapshot: dict[str, Any] | None = None
        self._session_reveals: dict[tuple[str, ...], set[str]] = {}
        self._blind_practice_attempt: bool = False
        self._posthoc_gen: int = 0
        self._posthoc_active_gen: int | None = None
        self._busy_buttons: list[QPushButton] = []
        self._shortcuts: list[QShortcut] = []
        self._private_nav_indices = (0, 1, 2, 3, 4, 5, 7)

        prune_audit(self._work, self._settings.retention_days)
        self.setMinimumSize(1060, 700)
        self.resize(1280, 800)
        self._build_shell()
        self._apply_theme()
        self._apply_direction()
        self._wire_runner()
        self.refresh_all()

    def _sync_integration_flags(self) -> None:
        self._session_state.set_integration_flags(
            providers={k: bool(v.get("enabled", False)) for k, v in self._settings.providers.items()},
            mcp={str(c.get("conn_id")): bool(c.get("enabled", False)) for c in self._settings.mcp_connections},
        )

    # ---------- Shell & Layout ----------

    def _build_shell(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_lay = QHBoxLayout(central)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        self.sidebar = QListWidget()
        self.sidebar.setObjectName("Sidebar")
        self.sidebar.setFixedWidth(226)
        self.sidebar.setAccessibleName("Navigation sidebar")
        self.sidebar.currentRowChanged.connect(self._on_nav_changed)
        root_lay.addWidget(self.sidebar)

        self.stack = QStackedWidget()
        root_lay.addWidget(self.stack, 1)

        self.stack.addWidget(self._build_home_page())
        self.stack.addWidget(self._build_results_page())
        self.stack.addWidget(self._build_roc_page())
        self.stack.addWidget(self._build_investigate_page())
        self.stack.addWidget(self._build_blind_page())

        self.data_page = DataScoringPage(
            work=self._work,
            runner=self._runner,
            get_use_mcp=lambda: self._settings.use_mcp,
            lang=self._lang,
            parent=self,
        )
        self._busy_buttons.extend(self.data_page.busy_buttons)
        self.stack.addWidget(self.data_page)

        self.privacy_page = PrivacyHelpPage(
            work=self._work,
            runner=self._runner,
            get_settings=lambda: self._settings,
            on_mode_change=self._on_session_mode_changed,
            session_state=self._session_state,
            lang=self._lang,
            parent=self,
        )
        self.stack.addWidget(self.privacy_page)

        self.stack.addWidget(self._build_reports_page())
        self.stack.addWidget(self._build_settings_page())

        self._populate_sidebar()
        self.sidebar.setCurrentRow(0)

        for idx in range(self.stack.count()):
            sc = QShortcut(QKeySequence(f"Ctrl+{idx + 1}"), self)
            sc.activated.connect(lambda i=idx: self._navigate_shortcut(i))
            self._shortcuts.append(sc)

        status = QStatusBar()
        self.setStatusBar(status)
        self.status_label = QLabel(tr(self._lang, "ready"))
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_bar_progress = QProgressBar()
        self.status_bar_progress.setMaximumWidth(220)
        self.status_bar_progress.setVisible(False)
        self.status_bar_progress.setAccessibleName("Task progress")
        self.cancel_task_btn = _make_btn(tr(self._lang, "cancel"), self._runner.cancel, "danger")
        self.cancel_task_btn.setVisible(False)
        status.addWidget(self.status_label, 1)
        status.addPermanentWidget(self.status_bar_progress)
        status.addPermanentWidget(self.cancel_task_btn)

    def _populate_sidebar(self) -> None:
        cur = self.sidebar.currentRow()
        self.sidebar.blockSignals(True)
        self.sidebar.clear()
        keys = (
            "nav_home",
            "nav_results",
            "nav_roc",
            "nav_investigate",
            "nav_blind",
            "nav_data",
            "nav_privacy",
            "nav_reports",
            "nav_settings",
        )
        for k in keys:
            self.sidebar.addItem(tr(self._lang, k))
        self.sidebar.setCurrentRow(max(0, cur))
        self.sidebar.blockSignals(False)
        if self._session_state.mode != SessionMode.PRIVATE_OFFLINE or self._session_state.transitioning:
            self._set_private_nav_locked(True)

    def _page_header(self, title_key: str) -> tuple[QLabel, QWidget]:
        wrap = QWidget()
        lay = QHBoxLayout(wrap)
        lay.setContentsMargins(0, 0, 0, 0)
        lbl = QLabel(tr(self._lang, title_key))
        lbl.setObjectName("PageTitle")
        lay.addWidget(lbl)
        lay.addStretch()
        return lbl, wrap

    # ---------- Page 1: Overview ----------

    def _build_home_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 20, 24, 20)
        lay.setSpacing(14)

        hdr_row = QHBoxLayout()
        hdr_row.setSpacing(12)
        self.shield_badge = _ShieldBadge(page)
        self.home_title, hdr = self._page_header("app_title")
        hdr_row.addWidget(self.shield_badge)
        hdr_row.addWidget(hdr, 1)
        lay.addLayout(hdr_row)
        self.home_sub = QLabel(tr(self._lang, "subtitle"))
        self.home_sub.setObjectName("Muted")
        lay.addWidget(self.home_sub)

        self.home_privacy_badge = QLabel("Privacy: PRIVATE_OFFLINE · Active source: None")
        self.home_privacy_badge.setObjectName("BannerText")
        self.home_privacy_badge.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.home_privacy_badge)

        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.card_cache = StudioCard(tr(self._lang, "card_cache"), "—", "IoT-23")
        self.card_latest = StudioCard(tr(self._lang, "card_latest"), "—", "")
        self.card_mode = StudioCard(tr(self._lang, "card_mode"), "—", "5 MCP tools")
        self.card_peak = StudioCard(tr(self._lang, "card_peak"), "—", "CPU 1-thread")
        self.card_wall = StudioCard(tr(self._lang, "card_wall"), "—", "")
        for c in (self.card_cache, self.card_latest, self.card_mode, self.card_peak, self.card_wall):
            cards.addWidget(c)
        lay.addLayout(cards)

        self.quick_box = QGroupBox(tr(self._lang, "quickstart_title"))
        ql = QHBoxLayout(self.quick_box)
        self.home_custom_btn = _make_btn(tr(self._lang, "btn_import_custom"), lambda: self._navigate_shortcut(5), "primary")
        self.home_demo_btn = _make_btn(tr(self._lang, "btn_run_demo"), self._run_demo, "secondary")
        ql.addWidget(self.home_custom_btn)
        ql.addWidget(self.home_demo_btn)
        ql.addStretch()
        self._busy_buttons.append(self.home_demo_btn)
        lay.addWidget(self.quick_box)

        self.home_state = StudioStateView()
        self.home_state.setMinimumHeight(140)
        self.home_state.retry_btn.setText(tr(self._lang, "btn_run_demo"))
        self.home_state.retry_btn.setAccessibleName(tr(self._lang, "btn_run_demo"))
        self.home_state.retry_requested.connect(self._run_demo)
        lay.addWidget(self.home_state)

        actions = QHBoxLayout()
        self.home_primary_btn = _make_btn(tr(self._lang, "btn_first_setup"), self._primary_home_action, "secondary")
        self.home_open_btn = _make_btn(tr(self._lang, "btn_open_report"), self._open_latest_private, "secondary")
        self.home_preview_btn = _make_btn(tr(self._lang, "btn_open_preview"), self._open_preview_html, "secondary")
        self.home_check_btn = _make_btn(tr(self._lang, "btn_check_ready"), self._run_readiness, "secondary")
        for b in (self.home_primary_btn, self.home_open_btn, self.home_preview_btn, self.home_check_btn):
            actions.addWidget(b)
        actions.addStretch()
        self._busy_buttons.extend([self.home_primary_btn, self.home_check_btn])
        lay.addLayout(actions)

        self.home_summary_table = QTableWidget(0, 5)
        self.home_summary_table.setHorizontalHeaderLabels(["Model", "Capture 44 H@20", "Precision@20", "AUC", "Mask Delta"])
        self.home_summary_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.home_summary_table.setMaximumHeight(160)
        self.home_summary_table.setAccessibleName("Overview model comparison summary")
        hh = self.home_summary_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        lay.addWidget(self.home_summary_table)

        self.home_readiness_label = QLabel("")
        self.home_readiness_label.setObjectName("Muted")
        self.home_readiness_label.setWordWrap(True)
        self.home_readiness_label.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.home_readiness_label)

        lay.addStretch()
        return page

    # ---------- Page 2: Results (48) ----------

    def _build_results_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.results_title, hdr = self._page_header("nav_results")
        lay.addWidget(hdr)

        self.ref_banner = QFrame()
        self.ref_banner.setObjectName("Banner")
        bl = QVBoxLayout(self.ref_banner)
        self.ref_banner_lbl = QLabel("")
        self.ref_banner_lbl.setObjectName("BannerText")
        self.ref_banner_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.sel_banner_lbl = QLabel("")
        self.sel_banner_lbl.setObjectName("Muted")
        self.sel_banner_lbl.setTextFormat(Qt.TextFormat.PlainText)
        bl.addWidget(self.ref_banner_lbl)
        bl.addWidget(self.sel_banner_lbl)
        lay.addWidget(self.ref_banner)

        filt = QHBoxLayout()
        self.f_capture = QComboBox()
        self.f_capture.setAccessibleName(tr(self._lang, "filter_capture"))
        self.f_variant = QComboBox()
        self.f_variant.setAccessibleName(tr(self._lang, "filter_variant"))
        self.f_model = QComboBox()
        self.f_model.setAccessibleName(tr(self._lang, "filter_model"))
        self.f_budget = QComboBox()
        self.f_budget.setAccessibleName(tr(self._lang, "filter_budget"))
        for key, box, vals in (
            ("filter_capture", self.f_capture, ["*", "21", "44"]),
            ("filter_variant", self.f_variant, ["*", "original", "masked"]),
            ("filter_model", self.f_model, ["*", "LR", "RF", "MLP"]),
            ("filter_budget", self.f_budget, ["*", "5", "10", "20", "50"]),
        ):
            filt.addWidget(QLabel(tr(self._lang, key)))
            box.setMinimumWidth(92)
            for v in vals:
                box.addItem(tr(self._lang, "filter_all") if v == "*" else v, v)
            box.currentIndexChanged.connect(self._apply_results_filter)
            filt.addWidget(box)
        filt.addStretch()
        lay.addLayout(filt)

        res_actions = QHBoxLayout()
        self.results_explain_btn = _make_btn(tr(self._lang, "explain_local"), self._explain_selected_result, "secondary")
        self.results_inspect_btn = _make_btn(tr(self._lang, "btn_inspect_evidence"), self._inspect_selected_evidence, "secondary")
        self.results_posthoc_btn = _make_btn(tr(self._lang, "posthoc_btn"), self._show_posthoc_comparison, "secondary")
        self.results_posthoc_btn.setEnabled(False)
        self.results_chart_toggle_btn = _make_btn(tr(self._lang, "chart_toggle_hide"), self._toggle_results_chart, "secondary")
        self.results_explain_toggle_btn = _make_btn(tr(self._lang, "explain_toggle_show"), self._toggle_results_explain, "secondary")
        self.results_refresh_btn = _make_btn(tr(self._lang, "refresh"), self._safe_refresh_all)
        res_actions.addWidget(self.results_explain_btn)
        res_actions.addWidget(self.results_inspect_btn)
        res_actions.addWidget(self.results_posthoc_btn)
        res_actions.addWidget(self.results_chart_toggle_btn)
        res_actions.addWidget(self.results_explain_toggle_btn)
        res_actions.addStretch()
        res_actions.addWidget(self.results_refresh_btn)
        lay.addLayout(res_actions)

        self.results_state = StudioStateView()
        self.results_state.retry_btn.setText(tr(self._lang, "btn_run_demo"))
        self.results_state.retry_requested.connect(self._run_demo)
        lay.addWidget(self.results_state)

        self.results_split = QSplitter(Qt.Orientation.Vertical)
        self.results_model = ResultsTableModel(self._lang, self)
        self.results_table = QTableView()
        self.results_table.setModel(self.results_model)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.results_table.setMinimumHeight(130)
        self.results_table.setAccessibleName("Study results table")
        vh = self.results_table.verticalHeader()
        if vh is not None:
            vh.setDefaultSectionSize(28)
        hh = self.results_table.horizontalHeader()
        if hh is not None:
            hh.setMinimumSectionSize(84)
            hh.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            hh.setStretchLastSection(True)
        self.results_split.addWidget(self.results_table)

        self.results_chart_box = QGroupBox("Model Comparison Chart")
        cbl = QVBoxLayout(self.results_chart_box)
        self.hits_chart = BarChart(title="Hits (H) by Model")
        cbl.addWidget(self.hits_chart)
        self.results_split.addWidget(self.results_chart_box)
        self.results_split.setStretchFactor(0, 3)
        self.results_split.setStretchFactor(1, 2)
        self.results_split.setSizes([340, 190])
        lay.addWidget(self.results_split, 1)

        self.results_explain_box = QPlainTextEdit()
        self.results_explain_box.setReadOnly(True)
        self.results_explain_box.setMaximumHeight(96)
        self.results_explain_box.setPlaceholderText("Select a row and click 'Explain Locally' (zero LLM, zero network).")
        self.results_explain_box.setAccessibleName("Local row explanation and privacy receipt")
        self.results_explain_box.setVisible(False)
        lay.addWidget(self.results_explain_box)
        return page

    # ---------- Page 3: ROC & Explanation ----------

    def _build_roc_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.roc_title, hdr = self._page_header("nav_roc")
        lay.addWidget(hdr)

        bar = QHBoxLayout()
        self.roc_capture = QComboBox()
        self.roc_capture.setAccessibleName("ROC capture selector")
        self.roc_capture.addItems(["44", "21"])
        self.roc_variant = QComboBox()
        self.roc_variant.setAccessibleName("ROC variant selector")
        self.roc_variant.addItems(["original", "masked"])
        self.imp_model = QComboBox()
        self.imp_model.setAccessibleName("Importance model selector")
        self.imp_model.addItems(["RF", "LR", "MLP"])
        for label_txt, w in (("Capture", self.roc_capture), ("Variant", self.roc_variant), ("Model", self.imp_model)):
            bar.addWidget(QLabel(label_txt))
            w.currentIndexChanged.connect(self._update_roc_page)
            bar.addWidget(w)
        bar.addStretch()
        lay.addLayout(bar)

        self.roc_state = StudioStateView()
        self.roc_state.retry_btn.setText(tr(self._lang, "btn_run_demo"))
        self.roc_state.retry_requested.connect(self._run_demo)
        lay.addWidget(self.roc_state)

        self.roc_tabs = QTabWidget()
        charts_tab = QWidget()
        cl = QHBoxLayout(charts_tab)
        roc_grp = QGroupBox(tr(self._lang, "chart_roc_title"))
        rl = QVBoxLayout(roc_grp)
        self.roc_chart = RocChart()
        rl.addWidget(self.roc_chart)
        self.imp_grp = QGroupBox(tr(self._lang, "chart_imp_title"))
        il = QVBoxLayout(self.imp_grp)
        self.imp_chart = ImportanceChart()
        il.addWidget(self.imp_chart)
        self.neg_imp_lbl = QLabel(tr(self._lang, "neg_imp_note"))
        self.neg_imp_lbl.setWordWrap(True)
        self.neg_imp_lbl.setObjectName("Muted")
        self.neg_imp_lbl.setTextFormat(Qt.TextFormat.PlainText)
        il.addWidget(self.neg_imp_lbl)
        self.roc_degrade_lbl = QLabel("")
        self.roc_degrade_lbl.setWordWrap(True)
        self.roc_degrade_lbl.setObjectName("BannerText")
        self.roc_degrade_lbl.setTextFormat(Qt.TextFormat.PlainText)
        il.addWidget(self.roc_degrade_lbl)
        cl.addWidget(roc_grp, 1)
        cl.addWidget(self.imp_grp, 1)
        self.roc_tabs.addTab(charts_tab, "Charts")

        alt_tab = QWidget()
        al = QHBoxLayout(alt_tab)
        self.roc_alt_table = QTableWidget(0, 3)
        self.roc_alt_table.setHorizontalHeaderLabels(["Model", "AUC", "Curve Points"])
        self.roc_alt_table.setAccessibleName("ROC accessible data table")
        self.imp_alt_table = QTableWidget(0, 3)
        self.imp_alt_table.setHorizontalHeaderLabels(["Feature", "Mean AUC Drop", "Std"])
        self.imp_alt_table.setAccessibleName("Importance accessible data table")
        for tbl in (self.roc_alt_table, self.imp_alt_table):
            tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            hdr_v = tbl.horizontalHeader()
            if hdr_v is not None:
                hdr_v.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
            al.addWidget(tbl)
        self.roc_tabs.addTab(alt_tab, tr(self._lang, "table_alt"))
        lay.addWidget(self.roc_tabs, 1)
        return page

    # ---------- Page 4: Investigation ----------

    def _build_investigate_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.inv_title, hdr = self._page_header("nav_investigate")
        lay.addWidget(hdr)

        bar = QHBoxLayout()
        self.inv_capture = QComboBox()
        self.inv_capture.addItems(["44", "21"])
        self.inv_capture.setAccessibleName("Investigation capture")
        self.inv_variant = QComboBox()
        self.inv_variant.addItems(["original", "masked"])
        self.inv_variant.setAccessibleName("Investigation variant")
        self.inv_model = QComboBox()
        self.inv_model.addItems(["RF", "LR", "MLP"])
        self.inv_model.setAccessibleName("Investigation model")
        self.inv_budget = QComboBox()
        self.inv_budget.addItems(["20", "5", "10", "50"])
        self.inv_budget.setAccessibleName("Investigation budget")
        for txt, w in (("Capture", self.inv_capture), ("Variant", self.inv_variant), ("Model", self.inv_model), ("K", self.inv_budget)):
            bar.addWidget(QLabel(txt))
            bar.addWidget(w)
        self.inv_run_btn = _make_btn(tr(self._lang, "run_investigate"), self._run_investigation, "primary")
        self._busy_buttons.append(self.inv_run_btn)
        self.inv_prov_toggle_btn = _make_btn(tr(self._lang, "inv_prov_show"), self._toggle_inv_provenance, "secondary")
        bar.addWidget(self.inv_run_btn)
        bar.addWidget(self.inv_prov_toggle_btn)
        bar.addStretch()
        lay.addLayout(bar)

        self.inv_state = StudioStateView()
        self.inv_state.retry_btn.setText(tr(self._lang, "btn_run_demo"))
        self.inv_state.retry_requested.connect(self._run_demo)
        lay.addWidget(self.inv_state)

        self.inv_mode_label = QLabel("")
        self.inv_mode_label.setObjectName("Muted")
        self.inv_mode_label.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.inv_mode_label)

        self.inv_text = QPlainTextEdit()
        self.inv_text.setReadOnly(True)
        self.inv_text.setAccessibleName("Investigation summary")
        lay.addWidget(self.inv_text, 1)

        self.inv_calls_grp = QGroupBox(tr(self._lang, "audit_calls"))
        gl = QVBoxLayout(self.inv_calls_grp)
        self.inv_calls_table = QTableWidget(0, 4)
        self.inv_calls_table.setHorizontalHeaderLabels(["Tool", "Reference", "UTC Time", "Status"])
        self.inv_calls_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.inv_calls_table.setAccessibleName("MCP audit calls table")
        hh = self.inv_calls_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        gl.addWidget(self.inv_calls_table)
        self.inv_calls_grp.setVisible(False)
        lay.addWidget(self.inv_calls_grp, 1)
        return page

    # ---------- Page 5: Blind Review ----------

    def _build_blind_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.blind_title, hdr = self._page_header("nav_blind")
        lay.addWidget(hdr)

        self.blind_intro_lbl = QLabel(tr(self._lang, "blind_intro"))
        self.blind_intro_lbl.setWordWrap(True)
        self.blind_intro_lbl.setObjectName("Muted")
        self.blind_intro_lbl.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.blind_intro_lbl)

        bar = QHBoxLayout()
        self.blind_capture = QComboBox()
        self.blind_capture.addItems(["44", "21"])
        self.blind_capture.setAccessibleName("Blind capture")
        self.blind_variant = QComboBox()
        self.blind_variant.addItems(["original", "masked"])
        self.blind_variant.setAccessibleName("Blind variant")
        self.blind_model = QComboBox()
        self.blind_model.addItems(["RF", "LR", "MLP"])
        self.blind_model.setAccessibleName("Blind model")
        self.blind_budget = QComboBox()
        self.blind_budget.addItems(["20", "5", "10", "50"])
        self.blind_budget.setAccessibleName("Blind budget")
        for txt, w in (
            ("Capture", self.blind_capture),
            ("Variant", self.blind_variant),
            ("Model", self.blind_model),
            ("K", self.blind_budget),
        ):
            bar.addWidget(QLabel(txt))
            w.currentIndexChanged.connect(self._reset_blind_view)
            bar.addWidget(w)
        self.blind_load_btn = _make_btn(tr(self._lang, "blind_load"), self._load_blind_queue, "primary")
        bar.addWidget(self.blind_load_btn)
        bar.addStretch()
        lay.addLayout(bar)

        self.blind_state = StudioStateView()
        self.blind_state.retry_btn.setText(tr(self._lang, "btn_run_demo"))
        self.blind_state.retry_requested.connect(self._run_demo)
        lay.addWidget(self.blind_state)

        self.blind_table = QTableWidget(0, 7)
        self.blind_table.setHorizontalHeaderLabels(
            ["ID", "proto", "service", "conn_state", "missing", "decision", "label"]
        )
        self.blind_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.blind_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.blind_table.setAccessibleName("Blind review queue table")
        self.blind_table.itemSelectionChanged.connect(self._show_selected_blind_detail)
        hh = self.blind_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        lay.addWidget(self.blind_table, 1)

        self.blind_detail_box = QPlainTextEdit()
        self.blind_detail_box.setReadOnly(True)
        self.blind_detail_box.setMaximumHeight(92)
        self.blind_detail_box.setPlaceholderText(tr(self._lang, "blind_detail_placeholder"))
        self.blind_detail_box.setAccessibleName("Selected blind flow 8 observed features and units")
        lay.addWidget(self.blind_detail_box)

        actions = QHBoxLayout()
        self.blind_progress_lbl = QLabel("")
        self.blind_progress_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.blind_reveal_btn = _make_btn(tr(self._lang, "blind_reveal"), self._reveal_blind, "primary")
        self.blind_reveal_btn.setEnabled(False)
        self.blind_clear_btn = _make_btn(tr(self._lang, "blind_clear"), self._clear_blind, "secondary")
        self.blind_export_btn = _make_btn(tr(self._lang, "blind_export"), lambda _checked: self._export_blind_csv(), "secondary")
        self.blind_export_btn.setEnabled(False)
        actions.addWidget(self.blind_progress_lbl)
        actions.addStretch()
        actions.addWidget(self.blind_reveal_btn)
        actions.addWidget(self.blind_clear_btn)
        actions.addWidget(self.blind_export_btn)
        lay.addLayout(actions)

        self.blind_result_lbl = QLabel("")
        self.blind_result_lbl.setWordWrap(True)
        self.blind_result_lbl.setObjectName("BannerText")
        self.blind_result_lbl.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.blind_result_lbl)
        return page

    # ---------- Page 8: Reports & History ----------

    def _build_reports_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.reports_title, hdr = self._page_header("nav_reports")
        lay.addWidget(hdr)

        self.reports_table = QTableWidget(0, 7)
        self.reports_table.setHorizontalHeaderLabels(["Run ID", "Workflow", "Origin", "State", "Mode", "Peak MB", "Wall s"])
        self.reports_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.reports_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.reports_table.setAccessibleName("Runs history table")
        hh = self.reports_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.reports_table.itemSelectionChanged.connect(self._on_report_selected)
        lay.addWidget(self.reports_table, 1)

        btns = QHBoxLayout()
        self.rep_load_btn = _make_btn("Load as Active", self._load_selected_run, "secondary")
        self.rep_private_btn = _make_btn(tr(self._lang, "reports_open_private"), self._open_selected_private, "primary")
        self.rep_public_btn = _make_btn(tr(self._lang, "reports_open_public"), lambda: self._open_selected_file("AegisMCP_Public.html"))
        self.rep_folder_btn = _make_btn(tr(self._lang, "reports_open_folder"), self._open_selected_folder)
        self.rep_csv_btn = _make_btn(tr(self._lang, "reports_export_csv"), self._export_selected_csv)
        self.rep_preview_btn = _make_btn(tr(self._lang, "btn_open_preview"), self._open_preview_html)
        self.rep_del_btn = _make_btn(tr(self._lang, "reports_delete_failed"), self._delete_selected_failed, "danger")
        self.rep_refresh_btn = _make_btn(tr(self._lang, "refresh"), self.refresh_all)
        for b in (
            self.rep_load_btn,
            self.rep_private_btn,
            self.rep_public_btn,
            self.rep_folder_btn,
            self.rep_csv_btn,
            self.rep_preview_btn,
            self.rep_del_btn,
            self.rep_refresh_btn,
        ):
            btns.addWidget(b)
        btns.addStretch()
        lay.addLayout(btns)
        return page

    # ---------- Page 9: Settings & Connections ----------

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.settings_title, hdr = self._page_header("nav_settings")
        lay.addWidget(hdr)

        self.settings_tabs = QTabWidget()
        lay.addWidget(self.settings_tabs, 1)

        # Tab 1: General & Storage
        gen = QWidget()
        gl = QVBoxLayout(gen)
        pref = QGroupBox(tr(self._lang, "settings_tab_general"))
        pl = QVBoxLayout(pref)

        row_t = QHBoxLayout()
        row_t.addWidget(QLabel(tr(self._lang, "settings_theme")))
        self.theme_combo = QComboBox()
        self.theme_combo.setAccessibleName("Theme selector")
        self.theme_combo.addItem(tr(self._lang, "theme_light"), "light")
        self.theme_combo.addItem(tr(self._lang, "theme_dark"), "dark")
        self.theme_combo.addItem(tr(self._lang, "theme_system"), "system")
        self.theme_combo.setCurrentIndex({"light": 0, "dark": 1, "system": 2}[self._settings.theme])
        self.theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        row_t.addWidget(self.theme_combo)
        row_t.addWidget(QLabel("Retention (days):"))
        self.retention_spin = QSpinBox()
        self.retention_spin.setRange(1, 365)
        self.retention_spin.setValue(self._settings.retention_days)
        self.retention_spin.setAccessibleName("Audit retention days")
        self.retention_spin.valueChanged.connect(self._on_retention_changed)
        row_t.addWidget(self.retention_spin)
        row_t.addStretch()
        pl.addLayout(row_t)

        self.mcp_checkbox = QCheckBox(tr(self._lang, "use_mcp"))
        self.mcp_checkbox.setChecked(self._settings.use_mcp)
        self.mcp_checkbox.setAccessibleName(tr(self._lang, "use_mcp"))
        self.mcp_checkbox.toggled.connect(self._on_mcp_toggled)
        pl.addWidget(self.mcp_checkbox)

        self.reduced_motion_chk = QCheckBox(tr(self._lang, "reduced_motion"))
        self.reduced_motion_chk.setChecked(self._settings.reduced_motion)
        self.reduced_motion_chk.setAccessibleName(tr(self._lang, "reduced_motion"))
        self.reduced_motion_chk.toggled.connect(self._on_reduced_motion_toggled)
        pl.addWidget(self.reduced_motion_chk)

        data_row = QHBoxLayout()
        self.data_dir_label = QLabel(f"{tr(self._lang, 'settings_data_dir')}: {safe_display(self._work)}")
        self.data_dir_label.setWordWrap(True)
        self.data_dir_label.setTextFormat(Qt.TextFormat.PlainText)
        self.open_data_btn = _make_btn(tr(self._lang, "open"), lambda: self._open_path(self._work))
        self.open_logs_btn = _make_btn(tr(self._lang, "settings_open_logs"), lambda: self._open_path(log_path(self._work).parent))
        self.rehash_cache_btn = _make_btn(tr(self._lang, "rehash_cache"), self._run_hash_cache)
        self.clear_cache_btn = _make_btn(tr(self._lang, "settings_clear_cache"), self._backup_cache_action, "danger")
        self.ready_btn = _make_btn(tr(self._lang, "btn_check_ready"), self._run_readiness)
        self._busy_buttons.extend([self.rehash_cache_btn, self.clear_cache_btn, self.ready_btn])
        data_row.addWidget(self.data_dir_label, 1)
        data_row.addWidget(self.open_data_btn)
        data_row.addWidget(self.open_logs_btn)
        data_row.addWidget(self.rehash_cache_btn)
        data_row.addWidget(self.clear_cache_btn)
        data_row.addWidget(self.ready_btn)
        pl.addLayout(data_row)
        gl.addWidget(pref)

        about = QGroupBox(tr(self._lang, "about_title"))
        al = QVBoxLayout(about)
        self.about_label = QLabel(tr(self._lang, "about_body", ver=APP_VERSION, core=CORE_VERSION))
        self.about_label.setWordWrap(True)
        self.about_label.setTextFormat(Qt.TextFormat.PlainText)
        al.addWidget(self.about_label)
        gl.addWidget(about)
        gl.addStretch()
        self.settings_tabs.addTab(gen, tr(self._lang, "settings_tab_general"))

        # Tab 2: Model Providers
        self.providers_widget = ProvidersSettingsWidget(
            work=self._work,
            runner=self._runner,
            get_settings=lambda: self._settings,
            on_changed=self._on_integrations_changed,
            session_state=self._session_state,
            on_receipt=self.privacy_page.set_receipt,
            parent=self,
        )
        self.settings_tabs.addTab(self.providers_widget, tr(self._lang, "settings_tab_providers"))

        # Tab 3: External MCP Connections
        self.mcp_conn_widget = McpConnectionsWidget(
            work=self._work,
            runner=self._runner,
            get_settings=lambda: self._settings,
            on_changed=self._on_integrations_changed,
            session_state=self._session_state,
            on_receipt=self.privacy_page.set_receipt,
            parent=self,
        )
        self.settings_tabs.addTab(self.mcp_conn_widget, tr(self._lang, "settings_tab_mcp"))
        return page

    def _on_integrations_changed(self) -> None:
        self._sync_integration_flags()
        self.privacy_page.refresh_providers()
        self.privacy_page.refresh_audit()
        self.providers_widget.sync_action_state()
        self.mcp_conn_widget.sync_action_state()

    # ---------- Theme, Direction & Session Mode ----------

    def _apply_theme(self) -> None:
        resolved = resolve_theme(self._settings.theme)
        self.setStyleSheet(self._theme_engine.build_app_qss(resolved))
        pal = self._theme_engine.palette(resolved)
        is_dark = resolved == "dark"
        self.hits_chart.set_theme_colors(pal.accent_primary, pal.text_primary, pal.border_default)
        self.roc_chart.set_theme_colors(dark=is_dark, text_hex=pal.text_primary, grid_hex=pal.border_default)
        self.imp_chart.set_theme_colors(pal.accent_primary, pal.text_primary, pal.border_default)
        self.shield_badge.set_colors(pal.accent_primary, pal.text_primary if is_dark else "#0f766e")

    def _apply_direction(self) -> None:
        from PyQt6.QtWidgets import QApplication

        app = QApplication.instance()
        if isinstance(app, QApplication):
            set_layout_direction(app, False)
        self.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.setWindowTitle(tr("en", "app_title"))

    def _set_private_nav_locked(self, locked: bool) -> None:
        for idx in self._private_nav_indices:
            item = self.sidebar.item(idx)
            if item is not None:
                flags = item.flags()
                if locked:
                    item.setFlags(flags & ~Qt.ItemFlag.ItemIsEnabled)
                else:
                    item.setFlags(flags | Qt.ItemFlag.ItemIsEnabled)
        self.results_refresh_btn.setEnabled(not locked)
        self.rep_refresh_btn.setEnabled(not locked)

    def _navigate_shortcut(self, idx: int) -> None:
        if (self._session_state.mode == SessionMode.PUBLIC_HELP or self._session_state.transitioning) and idx in self._private_nav_indices:
            self.status_label.setText("Private navigation locked while in Public Help mode.")
            return
        self.sidebar.setCurrentRow(idx)

    def _clear_sensitive_ui_state(self) -> None:
        self._posthoc_gen += 1
        self._posthoc_active_gen = None
        self._current_run = None
        self._current_folder = None
        self._current_workflow = ""
        self._runs = []
        self._reset_blind_view()
        self.card_latest.value_label.setText("—")
        self.card_mode.value_label.setText("—")
        self.card_peak.value_label.setText("—")
        self.card_wall.value_label.setText("—")
        self.home_open_btn.setEnabled(False)
        self.home_privacy_badge.setText(f"Privacy Mode: {self._session_state.mode.value}  ·  Active source: Closed")
        self.results_model.set_workflow("reference")
        self.results_model.set_rows([])
        self.results_explain_box.clear()
        self.results_explain_box.setVisible(False)
        self.results_explain_toggle_btn.setText(tr(self._lang, "explain_toggle_show"))
        self.results_posthoc_btn.setEnabled(False)
        self.ref_banner_lbl.clear()
        self.sel_banner_lbl.clear()
        self.roc_degrade_lbl.clear()
        self.hits_chart.set_data([], [])
        self.roc_chart.set_data({}, {})
        self.imp_chart.set_data({})
        self.roc_alt_table.setRowCount(0)
        self.imp_alt_table.setRowCount(0)
        self.home_summary_table.setRowCount(0)
        self.inv_text.clear()
        self.inv_mode_label.clear()
        self.inv_calls_table.setRowCount(0)
        self.reports_table.setRowCount(0)
        self.data_page.clear_sensitive_state()

    def _on_session_mode_changed(self, new_mode: SessionMode) -> None:
        self._session_state.begin_transition(new_mode, "User mode switch")
        self._pending_mode = new_mode
        self._transition_ticks = 0
        self._set_private_nav_locked(True)
        self.providers_widget.sync_action_state()
        self.mcp_conn_widget.sync_action_state()
        self.privacy_page._sync_mode_ui()
        if new_mode == SessionMode.PUBLIC_HELP:
            self._clear_sensitive_ui_state()
        self.data_page.reset_live_state()
        if self._runner.is_running():
            self._runner.cancel()
            QTimer.singleShot(50, self._poll_transition_complete)
        else:
            self._finish_mode_transition(new_mode)

    def _poll_transition_complete(self) -> None:
        if self._pending_mode is None:
            return
        self._transition_ticks += 1
        if not self._runner.is_running():
            target = self._pending_mode
            self._pending_mode = None
            self._finish_mode_transition(target)
            return
        if self._transition_ticks >= 100:
            self._session_state.abort_transition("Worker did not exit in time; locked offline")
            self._pending_mode = None
            self.privacy_page._sync_mode_ui()
            self.status_label.setText("Transition blocked: background worker did not exit cleanly.")
            return
        QTimer.singleShot(50, self._poll_transition_complete)

    def _finish_mode_transition(self, target: SessionMode) -> None:
        self._session_state.complete_transition(
            target,
            private_workspace_active=(target == SessionMode.PRIVATE_OFFLINE),
        )
        self._pending_mode = None
        if target == SessionMode.PUBLIC_HELP:
            self._set_private_nav_locked(True)
            self.sidebar.setCurrentRow(6)
            self.status_label.setText("Public Help mode active (private workspace closed & locked)")
        else:
            self._set_private_nav_locked(False)
            self.refresh_all()
        self.privacy_page._sync_mode_ui()
        self.providers_widget.sync_action_state()
        self.mcp_conn_widget.sync_action_state()

    def _private_mode_allowed(self) -> bool:
        return self._session_state.mode == SessionMode.PRIVATE_OFFLINE and not self._session_state.transitioning

    def _safe_refresh_all(self) -> None:
        if not self._private_mode_allowed():
            return
        self.refresh_all()

    def _on_theme_changed(self) -> None:
        theme = str(self.theme_combo.currentData())
        self._settings.theme = theme
        save_settings(self._settings, self._work)
        self._apply_theme()

    def _on_retention_changed(self, value: int) -> None:
        self._settings.retention_days = int(value)
        save_settings(self._settings, self._work)

    def _on_mcp_toggled(self, checked: bool) -> None:
        self._settings.use_mcp = checked
        save_settings(self._settings, self._work)

    def _on_reduced_motion_toggled(self, checked: bool) -> None:
        self._settings.reduced_motion = checked
        save_settings(self._settings, self._work)

    def _retranslate(self) -> None:
        self._populate_sidebar()
        self.home_title.setText(tr(self._lang, "app_title"))
        self.home_sub.setText(tr(self._lang, "subtitle"))
        self.quick_box.setTitle(tr(self._lang, "quickstart_title"))
        self.home_demo_btn.setText(tr(self._lang, "btn_run_demo"))
        self.home_custom_btn.setText(tr(self._lang, "btn_import_custom"))
        self.home_open_btn.setText(tr(self._lang, "btn_open_report"))
        self.home_preview_btn.setText(tr(self._lang, "btn_open_preview"))
        self.home_check_btn.setText(tr(self._lang, "btn_check_ready"))
        self.results_explain_btn.setText(tr(self._lang, "explain_local"))
        self.results_inspect_btn.setText(tr(self._lang, "btn_inspect_evidence"))
        self.results_posthoc_btn.setText(tr(self._lang, "posthoc_btn"))
        self.results_chart_toggle_btn.setText(
            tr(self._lang, "chart_toggle_hide" if not self.results_chart_box.isHidden() else "chart_toggle_show")
        )
        self.results_explain_toggle_btn.setText(
            tr(self._lang, "explain_toggle_hide" if not self.results_explain_box.isHidden() else "explain_toggle_show")
        )
        self.results_chart_box.setTitle("Model Comparison Chart")
        self.settings_tabs.setTabText(0, tr("en", "settings_tab_general"))
        self.settings_tabs.setTabText(1, tr("en", "settings_tab_providers"))
        self.settings_tabs.setTabText(2, tr("en", "settings_tab_mcp"))
        self.roc_tabs.setTabText(0, "Charts")
        self.roc_tabs.setTabText(1, tr("en", "table_alt"))
        self.reduced_motion_chk.setText(tr("en", "reduced_motion"))
        self.rehash_cache_btn.setText(tr("en", "rehash_cache"))
        self.reports_table.setHorizontalHeaderLabels(
            ["Run ID", "Workflow", "Origin", "State", "Mode", "Peak MB", "Wall s"]
        )
        self.blind_table.setHorizontalHeaderLabels(
            ["ID", "proto", "service", "conn_state", "missing", "decision", "label"]
        )
        self.inv_calls_table.setHorizontalHeaderLabels(
            ["Tool", "Reference", "UTC Time", "Status"]
        )
        self.roc_chart.set_lang(self._lang)
        self.imp_chart.set_lang(self._lang)
        self.providers_widget.set_lang(self._lang)
        self.mcp_conn_widget.set_lang(self._lang)
        self.card_cache.title_label.setText(tr(self._lang, "card_cache"))
        self.card_latest.title_label.setText(tr(self._lang, "card_latest"))
        self.card_mode.title_label.setText(tr(self._lang, "card_mode"))
        self.card_peak.title_label.setText(tr(self._lang, "card_peak"))
        self.card_wall.title_label.setText(tr(self._lang, "card_wall"))
        self.results_title.setText(tr(self._lang, "nav_results"))
        self.roc_title.setText(tr(self._lang, "nav_roc"))
        self.neg_imp_lbl.setText(tr(self._lang, "neg_imp_note"))
        self.inv_title.setText(tr(self._lang, "nav_investigate"))
        self.inv_run_btn.setText(tr(self._lang, "run_investigate"))
        self.inv_prov_toggle_btn.setText(
            tr(self._lang, "inv_prov_hide" if not self.inv_calls_grp.isHidden() else "inv_prov_show")
        )
        self.inv_calls_grp.setTitle(tr(self._lang, "audit_calls"))
        self.blind_title.setText(tr(self._lang, "nav_blind"))
        self.blind_intro_lbl.setText(tr(self._lang, "blind_intro"))
        self.blind_detail_box.setPlaceholderText(tr(self._lang, "blind_detail_placeholder"))
        self._show_selected_blind_detail()
        self.reports_title.setText(tr(self._lang, "nav_reports"))
        self.settings_title.setText(tr(self._lang, "nav_settings"))
        self.results_model.set_lang(self._lang)
        self.data_page.set_lang(self._lang)
        self.privacy_page.set_lang(self._lang)
        self.about_label.setText(tr(self._lang, "about_body", ver=APP_VERSION, core=CORE_VERSION))
        self.cancel_task_btn.setText(tr(self._lang, "cancel"))
        self.status_label.setText(tr(self._lang, "ready"))

    # ---------- Runner & Events ----------

    def _wire_runner(self) -> None:
        self._runner.busy_changed.connect(self._on_busy_changed)
        self._runner.progress.connect(self._on_task_progress)
        self._runner.done.connect(self._on_task_done)
        self._runner.failed.connect(self._on_task_failed)

    def _update_posthoc_btn_state(self) -> None:
        self.results_posthoc_btn.setEnabled(
            self._private_mode_allowed()
            and self._current_workflow == "reference"
            and not self._runner.is_running()
        )

    def _on_busy_changed(self, busy: bool) -> None:
        for btn in self._busy_buttons:
            btn.setEnabled(not busy)
        self._update_posthoc_btn_state()
        self.status_bar_progress.setVisible(busy)
        self.cancel_task_btn.setVisible(busy)
        self.privacy_page._sync_mode_ui()
        self.providers_widget.sync_action_state()
        self.mcp_conn_widget.sync_action_state()
        if busy:
            self.status_bar_progress.setRange(0, 0)
            self.status_label.setText(tr(self._lang, "running"))
        else:
            self.status_bar_progress.setRange(0, 100)
            self.status_bar_progress.setValue(0)
            self.status_label.setText(tr(self._lang, "ready"))

    def _on_task_progress(self, msg: dict[str, Any]) -> None:
        if msg.get("kind") == "stage":
            stage = int(msg.get("stage", 0))
            self.status_bar_progress.setRange(0, 4)
            self.status_bar_progress.setValue(stage)
            self.status_label.setText(f"{stage}/4 • {msg.get('message', '')}")

    def _on_task_done(self, task: str, result: dict[str, Any]) -> None:
        if task in ("setup", "offline", "demo", "custom_labelled"):
            if not self._private_mode_allowed():
                return
            folder = result.get("folder")
            self.refresh_all(preferred_folder=Path(folder) if folder else None)
            self.privacy_page.set_receipt(
                {"scope": task, "decision": "LOCAL_ONLY" if task != "setup" else "SUCCEEDED", "destination": "local_disk", "transport_outcome": "not_attempted" if task != "setup" else "manifest_verified"}
            )
        elif task == "investigate":
            if not self._private_mode_allowed():
                return
            rep = result.get("report", {})
            self._render_readable_investigation(rep)
            self.inv_mode_label.setText(f"Mode: {rep.get('mode', '')} | Ref: {rep.get('ref', '')}")
            self._populate_audit_calls(rep.get("calls", []))
        elif task in ("score", "score_offline"):
            if not self._private_mode_allowed():
                return
            self.data_page.display_score_result(result)
            self.privacy_page.set_receipt(
                {"scope": task, "decision": "LOCAL_ONLY", "destination": "none", "transport_outcome": "not_attempted"}
            )
        elif task == "preview_custom":
            if not self._private_mode_allowed():
                return
            self.data_page.display_preview_result(result)
        elif task == "hash_cache":
            if not self._private_mode_allowed():
                return
            cstatus = result.get("cache", [])
            ok_count = sum(1 for item in cstatus if item.get("verified"))
            self.card_cache.value_label.setText(tr(self._lang, "cache_verified", ok=ok_count, total=len(cstatus)))
            self.status_label.setText(f"Cache rehash complete: {ok_count}/{len(cstatus)} verified")
        elif task == "privacy_self_test":
            self.privacy_page.display_selftest_result(result)
        elif task == "public_help_remote":
            self.privacy_page.display_remote_answer(result)
        elif task == "public_checklist_refresh":
            self.privacy_page.display_checklist_refresh(result)
        elif task == "behavior_analyze":
            if not self._private_mode_allowed():
                return
            self.data_page.display_behavior_result(result)
            self.privacy_page.set_receipt(
                {"scope": "behavior_analyze", "decision": "LOCAL_ONLY", "destination": "none", "transport_outcome": "not_attempted", "bytes_sent": 0, "bytes_received": 0}
            )
        elif task == "provider_test":
            self.providers_widget.show_status(f"Test result: {result.get('message')} (HTTP {result.get('status')})")
            if isinstance(result.get("receipt"), dict):
                self.privacy_page.set_receipt(result["receipt"])
            self.privacy_page.refresh_audit()
        elif task == "provider_discover":
            self.providers_widget.apply_discovered_models(result.get("models", []))
            if isinstance(result.get("receipt"), dict):
                self.privacy_page.set_receipt(result["receipt"])
            else:
                self.privacy_page.set_receipt(
                    {"scope": "provider_discover", "decision": "SUCCEEDED", "destination": "provider_endpoint", "transport_outcome": "completed", "bytes_sent": "unknown", "bytes_received": "unknown"}
                )
            self.privacy_page.refresh_audit()
        elif task == "mcp_discover":
            tools = [t.get("name", "") for t in result.get("tools", [])]
            self.mcp_conn_widget.show_status(f"Discovered {len(tools)} unverified tool(s): {', '.join(tools[:10])}")
            if isinstance(result.get("receipt"), dict):
                self.privacy_page.set_receipt(result["receipt"])
            else:
                self.privacy_page.set_receipt(
                    {"scope": "mcp_discover", "decision": "SUCCEEDED", "destination": str(result.get("destination", "mcp_endpoint")), "transport_outcome": "completed", "bytes_sent": "unknown", "bytes_received": "unknown"}
                )
            self.privacy_page.refresh_audit()
        elif task == "mcp_call":
            self.mcp_conn_widget.show_status(f"MCP tool '{result.get('tool')}' completed (untrusted output received).")
            if isinstance(result.get("receipt"), dict):
                self.privacy_page.set_receipt(result["receipt"])
            self.privacy_page.remote_box.setPlainText(
                f"[UNTRUSTED EXTERNAL MCP OUTPUT • {result.get('tool')} • {result.get('protocol_version')}]\n"
                f"{result.get('untrusted_result', {})}"
            )
            self.privacy_page.refresh_audit()
        elif task == "posthoc":
            if (
                not self._private_mode_allowed()
                or self._current_workflow != "reference"
                or self._posthoc_active_gen is None
                or int(result.get("gen", -1)) != self._posthoc_active_gen
            ):
                return
            self._posthoc_active_gen = None
            lines = [f"[POST-HOC EXPLORATORY • K={result.get('budget_k')} • prior={result.get('train_prior_fallback')}]"]
            for cid_s, info in (result.get("captures") or {}).items():
                lbl = workflow_scope_label("reference", cid_s, self._lang)
                lines.append(f"{lbl}: {info['unseen_positives']} unseen / {info['total_positives']} positives")
                for r in info.get("rows", []):
                    lines.append(f"  - {r['model']}: {r['hits']} hits ({r['seen_hits']} seen, {r['unseen_hits']} unseen)")
            lines.append(str(result.get("disclaimer", "")))
            self._set_results_explain_text("\n".join(lines))
        elif task == "readiness":
            pkgs = result.get("packages", {})
            txt = f"{result.get('readiness')} • Python {pkgs.get('python')} • threads={result.get('native_threads')}"
            self.home_readiness_label.setText(txt)
            self.status_label.setText(txt)

    def _on_task_failed(self, task: str, err: dict[str, Any]) -> None:
        kind = str(err.get("kind", "internal"))
        receipt = err.get("receipt") if isinstance(err.get("receipt"), dict) else None
        if task == "posthoc":
            self._posthoc_active_gen = None
            if kind != "cancelled":
                self._set_results_explain_text(f"Post-hoc comparison unavailable: {err.get('message', '')}")
            return
        if kind == "cancelled":
            self.status_label.setText(tr(self._lang, "task_cancelled"))
            if task == "behavior_analyze":
                self.data_page.reset_live_state()
            if task in ("public_help_remote", "public_checklist_refresh", "mcp_call"):
                self.privacy_page.remote_box.clear()
            self.privacy_page.set_receipt(
                receipt or {"scope": task, "decision": "CANCELLED", "destination": "none", "transport_outcome": "cancelled", "bytes_sent": "unknown", "bytes_received": "unknown"}
            )
            return
        if task in ("provider_test", "provider_discover"):
            self.providers_widget.show_status(f"Failed ({kind}): {err.get('message', '')}")
            self.privacy_page.set_receipt(
                receipt or {"scope": task, "decision": "BLOCKED" if kind == "privacy" else "FAILED", "destination": "provider", "transport_outcome": kind, "bytes_sent": "unknown", "bytes_received": "unknown"}
            )
            self.privacy_page.refresh_audit()
            return
        if task in ("mcp_discover", "mcp_call"):
            self.mcp_conn_widget.show_status(f"Failed ({kind}): {err.get('message', '')}")
            if task == "mcp_call":
                self.privacy_page.remote_box.setPlainText(f"MCP tool call blocked or failed ({kind}): {err.get('message', '')}")
            self.privacy_page.set_receipt(
                receipt or {"scope": task, "decision": "BLOCKED" if kind == "privacy" else "FAILED", "destination": "mcp", "transport_outcome": kind, "bytes_sent": "unknown", "bytes_received": "unknown"}
            )
            self.privacy_page.refresh_audit()
            return
        if task == "behavior_analyze":
            self.data_page.show_behavior_error(f"Behavior analysis failed ({kind}): {err.get('message', '')}")
            return
        if task in ("public_help_remote", "public_checklist_refresh"):
            self.privacy_page.remote_box.setPlainText(f"Request blocked or failed ({kind}): {err.get('message', '')}")
            self.privacy_page.set_receipt(
                receipt or {"scope": task, "decision": "BLOCKED" if kind == "privacy" else "FAILED", "destination": "provider", "transport_outcome": kind, "bytes_sent": "unknown", "bytes_received": "unknown"}
            )
            self.privacy_page.refresh_audit()
            return
        key = "err_" + kind if kind in ("offline", "integrity", "disk", "input") else "err_internal"
        self.status_label.setText(tr(self._lang, key))
        if self.isVisible():
            QMessageBox.warning(self, tr(self._lang, "err_title"), f"{tr(self._lang, key)}\n{err.get('message', '')}")

    def _on_nav_changed(self, row: int) -> None:
        if (self._session_state.mode == SessionMode.PUBLIC_HELP or self._session_state.transitioning) and row in self._private_nav_indices:
            self.sidebar.blockSignals(True)
            self.sidebar.setCurrentRow(6)
            self.sidebar.blockSignals(False)
            return
        if 0 <= row < self.stack.count():
            self.stack.setCurrentIndex(row)
            if not self._settings.reduced_motion:
                w = self.stack.widget(row)
                if w is not None:
                    eff = QGraphicsOpacityEffect(w)
                    w.setGraphicsEffect(eff)
                    anim = QPropertyAnimation(eff, b"opacity", self)
                    anim.setDuration(150)
                    anim.setStartValue(0.86)
                    anim.setEndValue(1.0)
                    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                    anim.finished.connect(lambda widget=w: widget.setGraphicsEffect(None))
                    self._nav_anim = anim
                    anim.start()

    # ---------- Data Refresh ----------

    def refresh_all(self, *, preferred_folder: Path | None = None) -> None:
        if not self._private_mode_allowed():
            self._set_private_nav_locked(True)
            return
        cstatus = service.cache_status(self._work)
        ok_count = sum(1 for item in cstatus if item["verified"])
        self.card_cache.value_label.setText(tr(self._lang, "cache_verified", ok=ok_count, total=len(cstatus)))

        self._runs = service.list_runs(self._work)
        complete_runs = [r for r in self._runs if r["state"] == "complete"]
        chosen = None
        if preferred_folder is not None:
            chosen = next((r for r in complete_runs if Path(r["folder"]).resolve() == preferred_folder.resolve()), None)
        if chosen is None and complete_runs:
            chosen = complete_runs[0]

        prev_folder = self._current_folder
        if chosen is not None:
            self._current_folder = Path(chosen["folder"])
            self._current_workflow = str(chosen.get("workflow", "reference"))
            self._current_run = service.load_run(self._current_folder)
            self.card_latest.value_label.setText(str(chosen["run_id"])[-12:])
            self.card_mode.value_label.setText(str(chosen["mode"] or "—"))
            peak_mb = f"{(chosen['peak'] or 0) / (1024 * 1024):.1f} MB"
            self.card_peak.value_label.setText(peak_mb)
            self.card_wall.value_label.setText(f"{chosen['wall'] or 0:.2f} s")
            self.home_state.set_state("ready", "", "")
            self.home_open_btn.setEnabled(True)
            self._populate_overview_summary()
        else:
            self._current_folder = None
            self._current_workflow = ""
            self._current_run = None
            self.card_latest.value_label.setText("—")
            self.card_mode.value_label.setText("—")
            self.card_peak.value_label.setText("—")
            self.card_wall.value_label.setText("—")
            self.home_open_btn.setEnabled(False)
            self.home_summary_table.setRowCount(0)
            self.home_state.set_state("empty", tr(self._lang, "state_empty_title"), tr(self._lang, "state_empty_msg"))

        self.home_primary_btn.setText(
            tr(self._lang, "btn_retrain_offline" if ok_count == len(cstatus) else "btn_first_setup")
        )
        src_desc = (
            f"{workflow_scope_label(self._current_workflow, '—' if self._current_workflow == 'custom_labelled' else '44', 'en')} ({chosen['run_id'][-12:]})"
            if chosen is not None
            else "None"
        )
        self.home_privacy_badge.setText(
            f"Privacy Mode: {self._session_state.mode.value}  ·  Active source: {src_desc}"
        )
        if prev_folder != self._current_folder:
            self._reset_blind_view()

        self._sync_dynamic_scope_filters()
        self._update_results_page()
        self._update_roc_page()
        self._update_investigate_page()
        self._update_blind_state()
        self._update_reports_table()
        self.privacy_page.refresh_audit()

    def _sync_dynamic_scope_filters(self) -> None:
        rows = (self._current_run or {}).get("rows") or []
        caps = sorted({str(r["capture"]) for r in rows if r.get("capture") is not None}, key=int, reverse=True) or ["44"]
        buds = sorted({str(r["budget"]) for r in rows if r.get("budget") is not None}, key=int) or ["5", "10", "20", "50"]
        wf = self._current_workflow or "reference"

        def _refill_caps(combo: QComboBox, vals: list[str], *, include_all: bool = False) -> None:
            cur = str(combo.currentData() or "")
            combo.blockSignals(True)
            combo.clear()
            if include_all:
                combo.addItem(tr(self._lang, "filter_all"), "*")
            for val in vals:
                combo.addItem(workflow_scope_label(wf, val, self._lang), val)
            idx = combo.findData(cur)
            if idx >= 0:
                combo.setCurrentIndex(idx)
            combo.blockSignals(False)

        def _refill(combo: QComboBox, vals: list[str], *, include_all: bool = False) -> None:
            cur = str(combo.currentData() if include_all else combo.currentText())
            combo.blockSignals(True)
            combo.clear()
            if include_all:
                combo.addItem(tr(self._lang, "filter_all"), "*")
            for val in vals:
                combo.addItem(val, val)
            idx = combo.findData(cur) if include_all else combo.findText(cur)
            if idx >= 0:
                combo.setCurrentIndex(idx)
            combo.blockSignals(False)

        _refill_caps(self.f_capture, caps, include_all=True)
        _refill(self.f_budget, buds, include_all=True)
        _refill_caps(self.roc_capture, caps)
        _refill_caps(self.inv_capture, caps)
        _refill(self.inv_budget, buds)
        _refill_caps(self.blind_capture, caps)
        _refill(self.blind_budget, buds)

    def _populate_overview_summary(self) -> None:
        if not self._current_run:
            self.home_summary_table.setRowCount(0)
            return
        rows = self._current_run["rows"]
        caps = sorted({int(r["capture"]) for r in rows if r.get("capture") is not None}, reverse=True)
        target_cap = 44 if 44 in caps else (caps[0] if caps else 44)
        buds = sorted({int(r["budget"]) for r in rows if r.get("budget") is not None})
        target_bud = 20 if 20 in buds else (buds[-1] if buds else 20)
        short_scope = (
            "Custom" if self._current_workflow == "custom_labelled"
            else f"Demo {target_cap}" if self._current_workflow == "demo"
            else f"Cap {target_cap}"
        )
        self.home_summary_table.setHorizontalHeaderLabels(
            ["Model", f"{short_scope} (H@{target_bud})", f"Precision@{target_bud}", "AUC", "Mask Delta"]
        )
        summary = [r for r in rows if r["capture"] == target_cap and r["variant"] == "original" and r["budget"] == target_bud]
        self.home_summary_table.setRowCount(len(summary))
        for i, r in enumerate(summary):
            masked = next(
                (m for m in rows if m["capture"] == target_cap and m["variant"] == "masked" and m["model"] == r["model"] and m["budget"] == target_bud),
                None,
            )
            self.home_summary_table.setItem(i, 0, QTableWidgetItem(str(r["model"])))
            self.home_summary_table.setItem(i, 1, QTableWidgetItem(f"\u200e{r['H']} / {r['P']}\u200e"))
            self.home_summary_table.setItem(i, 2, QTableWidgetItem("—" if r["precision"] is None else f"{r['precision']:.3f}"))
            self.home_summary_table.setItem(i, 3, QTableWidgetItem("—" if r["auc"] is None else f"{r['auc']:.5f}"))
            dh = masked["delta_hits"] if masked else None
            self.home_summary_table.setItem(i, 4, QTableWidgetItem("—" if dh is None else f"\u200e{dh:+d}\u200e"))

    def _refresh_cache_only(self) -> None:
        """Refresh cache status & primary action after local import WITHOUT resetting active run."""
        cstatus = service.cache_status(self._work)
        ok_count = sum(1 for item in cstatus if item["verified"])
        self.card_cache.value_label.setText(tr(self._lang, "cache_verified", ok=ok_count, total=len(cstatus)))
        self.home_primary_btn.setText(
            tr(self._lang, "btn_retrain_offline" if ok_count == len(cstatus) else "btn_first_setup")
        )
        self.data_page._update_resolved_source()

    def _run_demo(self) -> None:
        if not self._private_mode_allowed():
            return
        self._runner.start("demo", work=str(self._work), use_mcp=self._settings.use_mcp)

    def _primary_home_action(self) -> None:
        if not self._private_mode_allowed():
            return
        if service.cache_ready(self._work):
            self._runner.start("offline", work=str(self._work), use_mcp=self._settings.use_mcp)
        else:
            self.open_setup_dialog()

    def open_setup_dialog(self) -> None:
        dlg = SetupDialog(
            self._runner,
            self._work,
            lang=self._lang,
            use_mcp=self._settings.use_mcp,
            session_state=self._session_state,
            parent=self,
        )
        dlg.exec()
        if dlg.imported_any and self._private_mode_allowed():
            self._refresh_cache_only()

    def _run_readiness(self) -> None:
        self._runner.start("readiness", work=str(self._work))

    def _run_hash_cache(self) -> None:
        if not self._private_mode_allowed():
            return
        self._runner.start("hash_cache", work=str(self._work), force_rehash=True)

    def _toggle_results_chart(self) -> None:
        show = not self.results_chart_box.isVisible()
        self.results_chart_box.setVisible(show)
        self.results_chart_toggle_btn.setText(tr(self._lang, "chart_toggle_hide" if show else "chart_toggle_show"))

    def _toggle_results_explain(self) -> None:
        show = not self.results_explain_box.isVisible()
        self.results_explain_box.setVisible(show)
        self.results_explain_toggle_btn.setText(tr(self._lang, "explain_toggle_hide" if show else "explain_toggle_show"))

    def _set_results_explain_text(self, text: str) -> None:
        self.results_explain_box.setPlainText(text)
        if not self.results_explain_box.isVisible():
            self.results_explain_box.setVisible(True)
            self.results_explain_toggle_btn.setText(tr(self._lang, "explain_toggle_hide"))

    def _explain_selected_result(self) -> None:
        idx = self.results_table.currentIndex()
        row = self.results_model.row_at(idx.row()) if idx.isValid() else self.results_model.row_at(0)
        if row is None:
            self._set_results_explain_text("No result row available to explain.")
            return
        cid = row.get("capture")
        ev_ref = f"local://study.sqlite#evidence/{cid}/{row.get('variant')}" if self._current_folder else ""
        info = explain_row_locally(row, lang=self._lang, workflow=self._current_workflow, evidence_ref=ev_ref)
        scope_lbl = workflow_scope_label(self._current_workflow, cid, self._lang)
        eff_k = row.get("K")
        req_k = row.get("budget")
        k_note = ""
        if eff_k is not None and req_k is not None and int(eff_k) != int(req_k):
            k_note = f"\n{tr(self._lang, 'effective_k_note', req=req_k, eff=eff_k)}"
        receipt = (
            f"\nPrivacy Receipt: scope=local_explain · mode={self._session_state.mode.value} · "
            f"decision=LOCAL_ONLY · transport=not_attempted"
        )
        self._set_results_explain_text(f"[{scope_lbl}]{k_note}\n" + info["text"] + receipt)
        self.privacy_page.set_receipt(
            {"scope": "local_row_explain", "decision": "LOCAL_ONLY", "destination": "none", "transport_outcome": "not_attempted", "bytes_sent": 0, "bytes_received": 0}
        )

    def _inspect_selected_evidence(self) -> None:
        if not self._private_mode_allowed() or not self._current_folder:
            return
        idx = self.results_table.currentIndex()
        row = self.results_model.row_at(idx.row()) if idx.isValid() else self.results_model.row_at(0)
        if row is None:
            return
        ci = self.inv_capture.findData(str(row.get("capture", "44")))
        if ci >= 0:
            self.inv_capture.setCurrentIndex(ci)
        self.inv_variant.setCurrentText(str(row.get("variant", "original")))
        self.inv_model.setCurrentText(str(row.get("model", "RF")))
        self.inv_budget.setCurrentText(str(row.get("budget", "20")))
        self.sidebar.setCurrentRow(3)

    def _show_posthoc_comparison(self) -> None:
        if not self._private_mode_allowed() or self._current_workflow != "reference":
            self._set_results_explain_text("Post-hoc lookup comparison applies to the IoT-23 Reference workflow only.")
            return
        self._posthoc_gen += 1
        gen = self._posthoc_gen
        self._posthoc_active_gen = gen
        self._set_results_explain_text(
            "Computing post-hoc lookup comparison in isolated worker..."
        )
        started = self._runner.start("posthoc", work=str(self._work), k=20, gen=gen)
        if not started:
            self._posthoc_active_gen = None
            self._set_results_explain_text("Another background task is currently running. Wait for it to finish and retry.")

    # ---------- Results ----------

    def _update_results_page(self) -> None:
        self._update_posthoc_btn_state()
        if not self._current_run:
            self.results_state.set_state("empty", tr(self._lang, "state_empty_title"), tr(self._lang, "state_empty_msg"))
            self.results_model.set_rows([])
            self.ref_banner_lbl.setText("")
            self.sel_banner_lbl.setText("")
            self.hits_chart.set_data([], [])
            return
        self.results_state.set_state("ready", "", "")
        rows = self._current_run["rows"]
        self.results_model.set_workflow(self._current_workflow)
        self.results_title.setText(f"{tr(self._lang, 'nav_results')} ({len(rows)})")
        ref = next(
            (r for r in rows if r["capture"] == 44 and r["variant"] == "original" and r["model"] == "RF" and r["budget"] == 20),
            None,
        )
        if ref and self._current_workflow == "reference":
            self.ref_banner_lbl.setVisible(True)
            self.ref_banner_lbl.setText(
                tr(
                    self._lang,
                    "ref_banner",
                    h=ref["H"],
                    p=ref["P"],
                    cap=ref["capacity"],
                    rank=ref["ranking"],
                    auc=f"{ref['auc']:.6f}" if ref["auc"] is not None else "—",
                )
            )
        elif self._current_workflow == "custom_labelled":
            self.ref_banner_lbl.setVisible(True)
            self.ref_banner_lbl.setText(
                f"Private Custom Dataset - {len(rows)} rows (not exported publicly by AegisMCP)"
            )
        elif self._current_workflow == "demo":
            self.ref_banner_lbl.setVisible(True)
            self.ref_banner_lbl.setText(
                f"Bundled Synthetic Demo - {len(rows)} rows (offline, independent of IoT-23)"
            )
        else:
            self.ref_banner_lbl.setVisible(False)
        self._apply_results_filter()

    def _apply_results_filter(self) -> None:
        if not self._current_run:
            return
        rows = self._current_run["rows"]
        cap = str(self.f_capture.currentData())
        var = str(self.f_variant.currentData())
        mod = str(self.f_model.currentData())
        bud = str(self.f_budget.currentData())
        filtered = [
            r
            for r in rows
            if (cap == "*" or str(r["capture"]) == cap)
            and (var == "*" or r["variant"] == var)
            and (mod == "*" or r["model"] == mod)
            and (bud == "*" or str(r["budget"]) == bud)
        ]
        self.results_model.set_rows(filtered)
        avail_caps = sorted({int(r["capture"]) for r in rows if r.get("capture") is not None}, reverse=True)
        chart_cap = (44 if 44 in avail_caps else (avail_caps[0] if avail_caps else 44)) if cap == "*" else int(cap)
        chart_var = "original" if var == "*" else var
        avail_buds = sorted({int(r["budget"]) for r in rows if r.get("budget") is not None})
        chart_bud = (20 if 20 in avail_buds else (avail_buds[-1] if avail_buds else 20)) if bud == "*" else int(bud)
        scope_lbl = workflow_scope_label(self._current_workflow, chart_cap, self._lang)
        var_lbl = tr(self._lang, "variant_original" if chart_var == "original" else "variant_masked")
        eff_k = None
        labels, values = [], []
        for m in ("LR", "RF", "MLP"):
            match = next(
                (r for r in rows if r["capture"] == chart_cap and r["variant"] == chart_var and r["model"] == m and r["budget"] == chart_bud),
                None,
            )
            if match and match["H"] is not None:
                labels.append(m)
                values.append(float(match["H"]))
                if eff_k is None and match.get("K") is not None:
                    eff_k = int(match["K"])
        k_desc = (
            tr(self._lang, "effective_k_note", req=chart_bud, eff=eff_k)
            if eff_k is not None and eff_k != chart_bud
            else f"K={chart_bud}"
        )
        sel_text = (
            f"Selected scope: {scope_lbl} - {var_lbl} - {k_desc} - Workflow: {self._current_workflow}"
        )
        self.sel_banner_lbl.setText(sel_text)
        chart_title = (
            f"Hits (H) by Model - {scope_lbl} ({var_lbl}, {k_desc})"
        )
        self.hits_chart.set_scope_caption(chart_title, unit=f"Hits H @ {k_desc}")
        self.hits_chart.set_data(labels, values)

    # ---------- ROC & Explain ----------

    def _update_roc_page(self) -> None:
        if not self._current_run:
            self.roc_state.set_state("empty", tr(self._lang, "state_empty_title"), tr(self._lang, "state_empty_msg"))
            self.roc_chart.set_data({}, {})
            self.imp_chart.set_data({})
            return
        self.roc_state.set_state("ready", "", "")
        raw_cid = self.roc_capture.currentData()
        cid = int(raw_cid) if raw_cid not in (None, "", "*") else int(self.roc_capture.currentText())
        var = self.roc_variant.currentText()
        model = self.imp_model.currentText()
        roc_all = self._current_run.get("roc") or {}
        rows = self._current_run.get("rows") or []
        curves, aucs = {}, {}
        for m in ("LR", "RF", "MLP"):
            curves[m] = roc_all.get(f"{cid}/{var}/{m}", [])
            row = next((r for r in rows if r["capture"] == cid and r["variant"] == var and r["model"] == m), None)
            aucs[m] = row["auc"] if row else None
        self.roc_chart.set_data(curves, aucs)

        imp_all = self._current_run.get("importance") or {}
        imp_entry = imp_all.get(f"{cid}/{model}", {})
        self.imp_chart.set_data(imp_entry.get("values", {}))
        self.imp_grp.setTitle(
            tr(self._lang, "chart_imp_title_masked" if var == "masked" else "chart_imp_title")
        )
        orig_row = next((r for r in rows if r["capture"] == cid and r["variant"] == "original" and r["model"] == model and r["budget"] == 20), None)
        mask_row = next((r for r in rows if r["capture"] == cid and r["variant"] == "masked" and r["model"] == model and r["budget"] == 20), None)
        if orig_row and mask_row:
            dh = int(mask_row["H"]) - int(orig_row["H"])
            self.roc_degrade_lbl.setText(
                f"Masking comparison (K={orig_row['K']}): Original H={orig_row['H']} vs. Masked H={mask_row['H']} (delta {dh:+d}). Global permutation importance only (computed on original data)."
            )
        else:
            self.roc_degrade_lbl.setText(
                "Global permutation importance on original data only - no per-flow explanation is invented."
            )

        roc_rows = self.roc_chart.to_table_rows()
        self.roc_alt_table.setRowCount(len(roc_rows))
        for r_i, tup in enumerate(roc_rows):
            for c_i, val in enumerate(tup):
                self.roc_alt_table.setItem(r_i, c_i, QTableWidgetItem(val))

        imp_rows = self.imp_chart.to_table_rows()
        self.imp_alt_table.setRowCount(len(imp_rows))
        for r_i, tup in enumerate(imp_rows):
            for c_i, val in enumerate(tup):
                self.imp_alt_table.setItem(r_i, c_i, QTableWidgetItem(val))

    # ---------- Investigation ----------

    def _toggle_inv_provenance(self) -> None:
        show = self.inv_calls_grp.isHidden()
        self.inv_calls_grp.setVisible(show)
        label = tr(self._lang, "inv_prov_hide" if show else "inv_prov_show")
        self.inv_prov_toggle_btn.setText(label)
        self.inv_prov_toggle_btn.setAccessibleName(label)

    def _render_readable_investigation(self, inv: dict[str, Any]) -> None:
        snap = inv.get("snapshot") or {}
        delta_v = int(inv.get("delta", 0) or 0)
        cid = snap.get("capture", 44)
        model = snap.get("model", "RF")
        bud = snap.get("budget", snap.get("K", 20))
        eff_k = snap.get("K", bud)
        var = snap.get("variant", "original")
        scope_lbl = workflow_scope_label(self._current_workflow, cid, self._lang)
        rows = (self._current_run or {}).get("rows") or []
        peer_hits = [
            f"{m}: {r['H']}/{r['P']}"
            for m in ("LR", "RF", "MLP")
            for r in rows
            if r.get("capture") == cid and r.get("variant") == var and r.get("budget") == bud and r.get("model") == m
        ]
        orig_r = next((r for r in rows if r.get("capture") == cid and r.get("variant") == "original" and r.get("budget") == bud and r.get("model") == model), None)
        mask_r = next((r for r in rows if r.get("capture") == cid and r.get("variant") == "masked" and r.get("budget") == bud and r.get("model") == model), None)
        side_by_side = (
            f"Original H={orig_r['H']} vs. Masked H={mask_r['H']} (delta {delta_v:+d})"
            if orig_r and mask_r
            else f"delta {delta_v:+d}"
        )
        lines = [
            f"Readable Investigation Evidence - {scope_lbl} - {var} - {model} - K={eff_k} ({inv.get('mode', '—')})",
            f"- Observed: {snap.get('H', '—')} of {snap.get('P', '—')} labelled positives inside top-{eff_k} (Capacity miss: {snap.get('capacity', '—')}, Ranking miss: {snap.get('ranking', '—')}).",
            f"- Byte-masking degradation: {side_by_side}.",
            f"- Model comparison (outside blind review): {' | '.join(peer_hits) if peer_hits else '—'}.",
            "- Missing context & limits: Only global permutation importance exists (no per-flow explanation). No host context or incident proof. MITRE ATT&CK mapping is unverified.",
            "- Next check: Inspect missing flow fields and local host/DNS context manually before escalating (no automated action).",
        ]
        self.inv_text.setPlainText("\n".join(lines))

    def _update_investigate_page(self) -> None:
        if not self._current_run:
            self.inv_state.set_state("empty", tr(self._lang, "state_empty_title"), tr(self._lang, "state_empty_msg"))
            self.inv_text.setPlainText("")
            self.inv_mode_label.setText("")
            self._populate_audit_calls([])
            self.inv_run_btn.setEnabled(False)
            return
        self.inv_state.set_state("ready", "", "")
        self.inv_run_btn.setEnabled(not self._runner.is_running())
        inv = self._current_run.get("investigation") or {}
        self.inv_mode_label.setText(f"Mode: {inv.get('mode', '—')} | Ref: {inv.get('ref', '—')}")
        self._render_readable_investigation(inv)
        self._populate_audit_calls(inv.get("calls", []))

    def _populate_audit_calls(self, calls: list[dict[str, Any]]) -> None:
        recent = calls[-10:]
        self.inv_calls_table.setRowCount(len(recent))
        for i, item in enumerate(recent):
            ref = str(item.get("ref", ""))
            tool_name = ref.rsplit("/", 1)[-1] if "/" in ref else ref
            self.inv_calls_table.setItem(i, 0, QTableWidgetItem(tool_name))
            self.inv_calls_table.setItem(i, 1, QTableWidgetItem(ref))
            self.inv_calls_table.setItem(i, 2, QTableWidgetItem(str(item.get("time", ""))))
            self.inv_calls_table.setItem(i, 3, QTableWidgetItem("PASS" if item.get("ok") else "FAIL"))

    def _run_investigation(self) -> None:
        if not self._current_folder:
            return
        raw_cid = self.inv_capture.currentData()
        cid = int(raw_cid) if raw_cid not in (None, "", "*") else int(self.inv_capture.currentText())
        self._runner.start(
            "investigate",
            work=str(self._work),
            folder=str(self._current_folder),
            cid=cid,
            budget=int(self.inv_budget.currentText()),
            model=self.inv_model.currentText(),
            variant=self.inv_variant.currentText(),
            use_mcp=self._settings.use_mcp,
            lang=self._lang,
        )

    # ---------- Blind Review (Strict Freeze, Snapshot Export & Practice Tracking) ----------

    def _update_blind_state(self) -> None:
        has_run = self._current_folder is not None
        self.blind_load_btn.setEnabled(has_run)
        if not has_run:
            self.blind_state.set_state("empty", tr(self._lang, "state_empty_title"), tr(self._lang, "state_empty_msg"))
        else:
            self.blind_state.set_state("ready", "", "")

    def _reset_blind_view(self) -> None:
        """Clear rows, decisions, snapshot, and revealed labels whenever scope or active run changes."""
        self._blind_queue = None
        self._blind_decisions.clear()
        self._blind_revealed = None
        self._blind_snapshot = None
        self._blind_practice_attempt = False
        self.blind_table.setRowCount(0)
        self.blind_detail_box.clear()
        self.blind_result_lbl.setText("")
        self._sync_blind_buttons()

    def _show_selected_blind_detail(self) -> None:
        if not self._blind_queue:
            self.blind_detail_box.clear()
            return
        row_i = self.blind_table.currentRow()
        rows = self._blind_queue.get("rows") or []
        if not (0 <= row_i < len(rows)):
            return
        item = rows[row_i]
        fields = item.get("fields") or {}
        missing = set(item.get("missing") or [])
        specs = (
            ("duration", "duration (s)"),
            ("orig_bytes", "orig_bytes (B)"),
            ("resp_bytes", "resp_bytes (B)"),
            ("orig_pkts", "orig_pkts (count)"),
            ("resp_pkts", "resp_pkts (count)"),
            ("proto", "proto"),
            ("service", "service"),
            ("conn_state", "conn_state"),
        )
        parts = []
        for k, label in specs:
            val = fields.get(k)
            if val is None or val == "" or k in missing:
                parts.append(f"{label}: MISSING")
            else:
                parts.append(f"{label}: {val}")
        header = (
            f"Flow {item.get('id')} - 8 observed features (labels, scores & model votes withheld until reveal):"
        )
        # Strictly exclude any truth, scores, or ranks while reviewing.
        self.blind_detail_box.setPlainText(header + "\n" + " | ".join(parts[:4]) + "\n" + " | ".join(parts[4:]))

    def _revealed_for_dataset(self) -> set[str]:
        # C44-0001, for example, is a row position shared by unrelated datasets.
        meta = (self._current_run or {}).get("metadata") or {}
        workflow = self._current_workflow
        key: tuple[str, ...] = (workflow, str(meta.get("dataset_version", "")))
        if workflow == "custom_labelled":
            files = meta.get("fingerprints") or {}
            split = files.get("test") or files.get("source") or {}
            # Keep the ordered test files stable across renames and training runs.
            digests = tuple(str(v) for v in split.values()) if isinstance(split, dict) else ()
            if not digests:
                digests = (str(meta.get("run_id") or self._current_folder),)
            key = (workflow, str(meta.get("split_mode", "")), *digests)
        return self._session_reveals.setdefault(key, set())

    def _load_blind_queue(self) -> None:
        if not self._current_folder:
            return
        raw_cid = self.blind_capture.currentData()
        cid = int(raw_cid) if raw_cid not in (None, "", "*") else int(self.blind_capture.currentText())
        try:
            self._blind_queue = service.blind_queue(
                self._current_folder,
                cid,
                self.blind_variant.currentText(),
                self.blind_model.currentText(),
                int(self.blind_budget.currentText()),
            )
        except ValueError as exc:
            self._reset_blind_view()
            self.blind_result_lbl.setText(str(exc))
            return
        self._blind_decisions.clear()
        self._blind_revealed = None
        self._blind_snapshot = None
        eids = [str(e) for e in self._blind_queue["eids"]]
        self._blind_practice_attempt = not self._revealed_for_dataset().isdisjoint(eids)
        scope_lbl = workflow_scope_label(self._current_workflow, cid, self._lang)
        self.blind_result_lbl.setText(
            f"{scope_lbl} · {tr(self._lang, 'blind_practice_note')}"
            if self._blind_practice_attempt
            else ""
        )
        rows = self._blind_queue["rows"]
        self.blind_table.setRowCount(len(rows))
        for i, item in enumerate(rows):
            fields = item.get("fields", {})
            self.blind_table.setItem(i, 0, QTableWidgetItem(str(item["id"])))
            self.blind_table.setItem(i, 1, QTableWidgetItem(str(fields.get("proto") or "—")))
            self.blind_table.setItem(i, 2, QTableWidgetItem(str(fields.get("service") or "—")))
            self.blind_table.setItem(i, 3, QTableWidgetItem(str(fields.get("conn_state") or "—")))
            self.blind_table.setItem(i, 4, QTableWidgetItem(", ".join(item.get("missing", [])) or "—"))

            combo = QComboBox()
            combo.addItem("—", "")
            combo.addItem(tr(self._lang, "blind_review"), "review")
            combo.addItem(tr(self._lang, "blind_dismiss"), "dismiss")
            eid = str(item["id"])
            combo.setAccessibleName(f"Decision for {eid}")
            combo.currentIndexChanged.connect(lambda _idx, e=eid, c=combo: self._set_blind_decision(e, str(c.currentData())))
            self.blind_table.setCellWidget(i, 5, combo)
            self.blind_table.setItem(i, 6, QTableWidgetItem("?"))
        self._sync_blind_buttons()

    def _set_blind_decision(self, eid: str, choice: str) -> None:
        if self._blind_snapshot is not None:
            return
        if choice in ("review", "dismiss"):
            self._blind_decisions[eid] = choice
        else:
            self._blind_decisions.pop(eid, None)
        self._sync_blind_buttons()

    def _sync_blind_buttons(self) -> None:
        total = len(self._blind_queue["eids"]) if self._blind_queue else 0
        frozen = self._blind_snapshot is not None
        done = len(self._blind_snapshot["decisions"]) if frozen and self._blind_snapshot else len(self._blind_decisions)
        self.blind_progress_lbl.setText(tr(self._lang, "blind_progress", done=done, total=total))
        self.blind_reveal_btn.setEnabled(total > 0 and done == total and not frozen)
        self.blind_export_btn.setEnabled(total > 0 and (frozen or done > 0))

    def _reveal_blind(self) -> None:
        if not self._current_folder or not self._blind_queue or self._blind_snapshot is not None:
            return
        if len(self._blind_decisions) != len(self._blind_queue["eids"]):
            QMessageBox.warning(self, tr(self._lang, "err_title"), "Record a decision for every row before revealing labels.")
            return
        frozen_decisions = dict(self._blind_decisions)
        try:
            res = service.reveal(
                self._current_folder,
                frozen_decisions,
                cid=self._blind_queue["capture"],
                variant=self._blind_queue["variant"],
                model=self._blind_queue["model"],
                budget=self._blind_queue["budget"],
            )
        except ValueError as exc:
            QMessageBox.warning(self, tr(self._lang, "err_title"), str(exc))
            return
        attempt_type = "practice" if self._blind_practice_attempt else "blind"
        frozen_labels = dict(res["labels"])
        self._blind_revealed = res
        self._blind_snapshot = {
            "eids": list(self._blind_queue["eids"]),
            "decisions": frozen_decisions,
            "labels": frozen_labels,
            "summary": dict(res),
            "attempt_type": attempt_type,
            "capture": self._blind_queue["capture"],
            "variant": self._blind_queue["variant"],
            "model": self._blind_queue["model"],
            "budget": self._blind_queue["budget"],
        }
        self._revealed_for_dataset().update(str(e) for e in self._blind_queue["eids"])
        for i, eid in enumerate(self._blind_snapshot["eids"]):
            w = self.blind_table.cellWidget(i, 5)
            if isinstance(w, QComboBox):
                w.setEnabled(False)
            lbl = "Malicious (1)" if frozen_labels[eid] == 1 else "Benign (0)"
            self.blind_table.setItem(i, 6, QTableWidgetItem(lbl))
        summary_txt = tr(
            self._lang,
            "blind_revealed",
            hits=res["hits"],
            k=res["K"],
            rev=res["reviewed"],
            rev_hits=res["reviewed_hits"],
            dis=res["dismissed"],
            dis_pos=res["dismissed_positives"],
        )
        if attempt_type == "practice":
            summary_txt = f"{tr(self._lang, 'blind_practice_badge')} {summary_txt}"
        self.blind_result_lbl.setText(summary_txt)
        self._sync_blind_buttons()

    def _clear_blind(self) -> None:
        self._blind_decisions.clear()
        self._blind_revealed = None
        self._blind_snapshot = None
        eids = [str(e) for e in self._blind_queue["eids"]] if self._blind_queue else []
        self._blind_practice_attempt = not self._revealed_for_dataset().isdisjoint(eids)
        self.blind_result_lbl.setText(
            tr(self._lang, "blind_practice_note") if self._blind_practice_attempt else ""
        )
        for i in range(self.blind_table.rowCount()):
            w = self.blind_table.cellWidget(i, 5)
            if isinstance(w, QComboBox):
                w.blockSignals(True)
                w.setEnabled(True)
                w.setCurrentIndex(0)
                w.blockSignals(False)
            self.blind_table.setItem(i, 6, QTableWidgetItem("?"))
        self._sync_blind_buttons()

    def _export_blind_csv(self, out_override: str | None = None) -> str | None:
        if not self._blind_queue and self._blind_snapshot is None:
            return None
        if self._blind_snapshot is None and not self._blind_decisions:
            return None
        if out_override is not None:
            out = out_override
        else:
            out, _ = QFileDialog.getSaveFileName(self, tr(self._lang, "save_as"), "decisions.csv", "CSV (*.csv)")
        if not out:
            return None
        with Path(out).open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["evidence_id", "decision", "label_if_revealed", "attempt_type"])
            if self._blind_snapshot is not None:
                snap = self._blind_snapshot
                for eid in snap["eids"]:
                    writer.writerow([eid, snap["decisions"].get(eid, ""), snap["labels"].get(eid, ""), snap["attempt_type"]])
            elif self._blind_queue is not None:
                attempt_type = "practice" if self._blind_practice_attempt else "unrevealed"
                for eid in self._blind_queue["eids"]:
                    writer.writerow([eid, self._blind_decisions.get(eid, ""), "", attempt_type])
        return out

    # ---------- Reports & History ----------

    def _update_reports_table(self) -> None:
        self.reports_table.setRowCount(len(self._runs))
        for i, r in enumerate(self._runs):
            state_lbl = tr(self._lang, f"state_{r['state']}")
            peak_mb = f"{r['peak'] / (1024 * 1024):.1f}" if r.get("peak") else "—"
            wall_s = f"{r['wall']:.2f}" if r.get("wall") is not None else "—"
            self.reports_table.setItem(i, 0, QTableWidgetItem(str(r["run_id"])))
            self.reports_table.setItem(i, 1, QTableWidgetItem(str(r.get("workflow", "reference"))))
            self.reports_table.setItem(i, 2, QTableWidgetItem(str(r.get("origin", "—"))))
            self.reports_table.setItem(i, 3, QTableWidgetItem(state_lbl))
            self.reports_table.setItem(i, 4, QTableWidgetItem(str(r.get("mode") or "—")))
            self.reports_table.setItem(i, 5, QTableWidgetItem(peak_mb))
            self.reports_table.setItem(i, 6, QTableWidgetItem(wall_s))
        if self._runs:
            self.reports_table.selectRow(0)
        self._on_report_selected()

    def _selected_run_entry(self) -> dict[str, Any] | None:
        row = self.reports_table.currentRow()
        if 0 <= row < len(self._runs):
            return self._runs[row]
        return None

    def _on_report_selected(self) -> None:
        entry = self._selected_run_entry()
        is_complete = entry is not None and entry["state"] == "complete"
        is_private = entry is not None and entry.get("origin") == "PRIVATE"
        is_failed = entry is not None and entry["state"] == "failed"
        self.rep_load_btn.setEnabled(is_complete)
        self.rep_private_btn.setEnabled(is_complete)
        # Private custom runs NEVER have a public export.
        self.rep_public_btn.setEnabled(is_complete and not is_private)
        self.rep_csv_btn.setEnabled(is_complete)
        self.rep_folder_btn.setEnabled(entry is not None)
        self.rep_del_btn.setEnabled(is_failed)

    def _load_selected_run(self) -> None:
        if not self._private_mode_allowed():
            return
        entry = self._selected_run_entry()
        if entry and entry["state"] == "complete":
            self.refresh_all(preferred_folder=Path(entry["folder"]))

    def _open_selected_private(self) -> None:
        entry = self._selected_run_entry()
        if not entry:
            return
        folder = Path(entry["folder"])
        for name in ("Results_Private.html", "Results.html"):
            if (folder / name).is_file():
                self._open_path(folder / name)
                return

    def _open_selected_file(self, filename: str) -> None:
        entry = self._selected_run_entry()
        if entry:
            self._open_path(Path(entry["folder"]) / filename)

    def _open_selected_folder(self) -> None:
        entry = self._selected_run_entry()
        if entry:
            self._open_path(Path(entry["folder"]))

    def _export_selected_csv(self) -> None:
        entry = self._selected_run_entry()
        if not entry:
            return
        src = Path(entry["folder"]) / "metrics.csv"
        if not src.is_file():
            return
        out, _ = QFileDialog.getSaveFileName(self, tr(self._lang, "save_as"), "metrics.csv", "CSV (*.csv)")
        if out:
            Path(out).write_bytes(src.read_bytes())

    def _delete_selected_failed(self) -> None:
        entry = self._selected_run_entry()
        if not entry or entry["state"] == "complete":
            return
        ans = QMessageBox.question(
            self,
            tr(self._lang, "confirm"),
            tr(self._lang, "delete_confirm", rid=entry["run_id"]),
        )
        if ans == QMessageBox.StandardButton.Yes:
            service.delete_failed_run(entry["folder"], work=self._work)
            self.refresh_all()

    def _open_latest_private(self) -> None:
        if not self._current_folder:
            return
        for name in ("Results_Private.html", "Results.html"):
            if (self._current_folder / name).is_file():
                self._open_path(self._current_folder / name)
                return

    def _open_preview_html(self) -> None:
        cands = (ROOT / "Preview_EN.html", ROOT / "docs" / "Preview_EN.html")
        for cand in cands:
            if cand.is_file():
                self._open_path(cand)
                return

    def _backup_cache_action(self) -> None:
        if not self._private_mode_allowed():
            return
        ans = QMessageBox.question(
            self,
            tr(self._lang, "confirm"),
            tr(self._lang, "settings_clear_cache_confirm"),
        )
        if ans == QMessageBox.StandardButton.Yes:
            service.backup_cache(self._work)
            self.refresh_all()

    @staticmethod
    def _open_path(path: Path) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.resolve())))

    def closeEvent(self, event: Any) -> None:
        self._runner.shutdown()
        super().closeEvent(event)
