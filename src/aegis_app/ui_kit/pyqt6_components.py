# Vendored from Smaili UI Kit v1.0.0 (smaili-python-studio-pro design-library).
"""Smaili UI Kit v1.0.0 — Reusable PyQt6 Components (Light/Dark, English LTR, Windows DPI)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

ThemeMode = Literal["light", "dark"]
StateMode = Literal["loading", "empty", "error", "ready"]


def apply_dpi_awareness() -> None:
    """Configure Windows High-DPI rounding before instantiating QApplication."""
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )


def set_layout_direction(app: QApplication, _unused: bool = False) -> None:
    """Enforce English Left-to-Right layout direction."""
    app.setLayoutDirection(Qt.LayoutDirection.LeftToRight)


@dataclass(frozen=True)
class StudioPalette:
    bg_canvas: str
    bg_surface: str
    bg_subtle: str
    text_primary: str
    text_secondary: str
    border_default: str
    accent_primary: str
    accent_hover: str
    accent_on: str
    danger_bg: str
    danger_text: str
    focus_ring: str


class StudioTheme:
    """Loads semantic tokens from tokens.json and builds QSS stylesheets."""

    def __init__(self, tokens_path: Path | None = None) -> None:
        path = tokens_path or (Path(__file__).parent / "tokens.json")
        self._data = json.loads(path.read_text(encoding="utf-8"))

    def palette(self, mode: ThemeMode = "light") -> StudioPalette:
        t = self._data["themes"][mode]
        return StudioPalette(
            bg_canvas=t["bgCanvas"],
            bg_surface=t["bgSurface"],
            bg_subtle=t["bgSubtle"],
            text_primary=t["textPrimary"],
            text_secondary=t["textSecondary"],
            border_default=t["borderDefault"],
            accent_primary=t["accentPrimary"],
            accent_hover=t["accentHover"],
            accent_on=t["accentOn"],
            danger_bg=t["statusDangerBg"],
            danger_text=t["statusDangerText"],
            focus_ring=t["focusRing"],
        )

    def build_qss(self, mode: ThemeMode = "light") -> str:
        p = self.palette(mode)
        return f"""
        QWidget {{
            background-color: {p.bg_canvas};
            color: {p.text_primary};
            font-family: 'Segoe UI Variable', 'Segoe UI', Tahoma, sans-serif;
            font-size: 14px;
        }}
        QFrame#StudioCard {{
            background-color: {p.bg_surface};
            border: 1px solid {p.border_default};
            border-radius: 10px;
        }}
        QPushButton[variant="primary"] {{
            background-color: {p.accent_primary};
            color: {p.accent_on};
            border: 1px solid {p.accent_primary};
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 600;
        }}
        QPushButton[variant="primary"]:hover {{
            background-color: {p.accent_hover};
        }}
        QPushButton[variant="secondary"] {{
            background-color: {p.bg_surface};
            color: {p.text_primary};
            border: 1px solid {p.border_default};
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 600;
        }}
        QPushButton[variant="danger"] {{
            background-color: {p.danger_bg};
            color: {p.danger_text};
            border: 1px solid {p.danger_text};
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 600;
        }}
        QPushButton:focus, QTableWidget:focus {{
            border: 2px solid {p.focus_ring};
        }}
        QTableWidget {{
            background-color: {p.bg_surface};
            alternate-background-color: {p.bg_subtle};
            gridline-color: {p.border_default};
            border: 1px solid {p.border_default};
            border-radius: 8px;
        }}
        QHeaderView::section {{
            background-color: {p.bg_subtle};
            color: {p.text_primary};
            padding: 8px;
            border: none;
            border-bottom: 1px solid {p.border_default};
            font-weight: 600;
        }}
        """


class StudioButton(QPushButton):
    """Accessible themed button with explicit variant and keyboard focus."""

    def __init__(
        self,
        text: str,
        variant: Literal["primary", "secondary", "danger"] = "primary",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(text, parent)
        self.setProperty("variant", variant)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(text)


class StudioCard(QFrame):
    """Reusable KPI or content card."""

    def __init__(self, title: str, value: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StudioCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(6)

        self.title_label = QLabel(title)
        self.title_label.setStyleSheet("font-size: 13px; font-weight: 600; background: transparent;")
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet("font-size: 24px; font-weight: 700; background: transparent;")
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)

        if subtitle:
            self.subtitle_label = QLabel(subtitle)
            self.subtitle_label.setStyleSheet("font-size: 12px; background: transparent;")
            layout.addWidget(self.subtitle_label)


class StudioDataTable(QTableWidget):
    """Keyboard-accessible read-only data table with auto-stretching columns."""

    def __init__(self, headers: Sequence[str], rows: Sequence[Sequence[str]], parent: QWidget | None = None) -> None:
        super().__init__(len(rows), len(headers), parent)
        self.setHorizontalHeaderLabels(list(headers))
        self.setAlternatingRowColors(True)
        self.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        header = self.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r_idx, row in enumerate(rows):
            for c_idx, cell in enumerate(row):
                self.setItem(r_idx, c_idx, QTableWidgetItem(str(cell)))


class StudioStateView(QFrame):
    """Unified Loading / Empty / Error / Recovery state view."""

    retry_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StudioCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(6)

        self.heading = QLabel("")
        self.heading.setStyleSheet("font-size: 16px; font-weight: 700; background: transparent;")
        self.body = QLabel("")
        self.body.setWordWrap(True)
        self.body.setStyleSheet("font-size: 14px; background: transparent;")

        actions = QHBoxLayout()
        self.retry_btn = StudioButton("Retry", variant="primary")
        self.retry_btn.setMinimumHeight(36)
        self.retry_btn.clicked.connect(self.retry_requested.emit)
        actions.addWidget(self.retry_btn)
        actions.addStretch()

        layout.addWidget(self.heading)
        layout.addWidget(self.body)
        layout.addLayout(actions)
        self.set_state("ready", "", "")

    def set_state(self, state: StateMode, title: str, message: str) -> None:
        self.heading.setText(title)
        self.body.setText(message)
        self.retry_btn.setVisible(state in ("error", "empty"))
        self.setVisible(state != "ready")
