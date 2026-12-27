"""Theme builder extending Smaili UI Kit tokens with light/dark/system support."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

from aegis_app.ui_kit.pyqt6_components import StudioPalette, StudioTheme

ResolvedTheme = Literal["light", "dark"]


def detect_system_theme() -> ResolvedTheme:
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as key:
                value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if int(value) == 1 else "dark"
        except OSError:
            return "light"
    return "light"


def resolve_theme(choice: str) -> ResolvedTheme:
    if choice == "dark":
        return "dark"
    if choice == "light":
        return "light"
    return detect_system_theme()


class AegisTheme(StudioTheme):
    """Builds full application QSS from Smaili UI Kit tokens.json."""

    def __init__(self, tokens_path: Path | None = None) -> None:
        super().__init__(tokens_path=tokens_path)

    def build_app_qss(self, mode: ResolvedTheme = "light") -> str:
        p: StudioPalette = self.palette(mode)
        t = self._data["themes"][mode]
        base = self.build_qss(mode)
        extra = f"""
        QMainWindow, QDialog {{
            background-color: {p.bg_canvas};
            color: {p.text_primary};
        }}
        QListWidget#Sidebar {{
            background-color: {p.bg_surface};
            border: none;
            border-right: 1px solid {p.border_default};
            padding: 8px;
            outline: none;
        }}
        QListWidget#Sidebar::item {{
            padding: 10px 14px;
            margin: 2px 0px;
            border-radius: 8px;
            color: {p.text_secondary};
            font-weight: 600;
        }}
        QListWidget#Sidebar::item:hover {{
            background-color: {p.bg_subtle};
            color: {p.text_primary};
        }}
        QListWidget#Sidebar::item:selected {{
            background-color: {p.accent_primary};
            color: {p.accent_on};
        }}
        QListWidget#Sidebar:focus {{
            border: 2px solid {p.focus_ring};
        }}
        QFrame#Banner {{
            background-color: {t["statusSuccessBg"]};
            border: 1px solid {t["statusSuccessText"]};
            border-radius: 8px;
            padding: 8px 12px;
        }}
        QLabel#BannerText {{
            color: {t["statusSuccessText"]};
            font-weight: 600;
            background: transparent;
        }}
        QLabel#PageTitle {{
            font-size: 20px;
            font-weight: 700;
            color: {p.text_primary};
            background: transparent;
        }}
        QLabel#Muted {{
            color: {t["textMuted"]};
            font-size: 13px;
            background: transparent;
        }}
        QLabel#ErrorText {{
            color: {p.danger_text};
            background-color: {p.danger_bg};
            border: 1px solid {p.danger_text};
            border-radius: 6px;
            padding: 8px 12px;
            font-weight: 600;
        }}
        QTableView {{
            background-color: {p.bg_surface};
            alternate-background-color: {p.bg_subtle};
            gridline-color: {p.border_default};
            border: 1px solid {p.border_default};
            border-radius: 8px;
            selection-background-color: {p.accent_primary};
            selection-color: {p.accent_on};
        }}
        QTableView:focus, QComboBox:focus, QLineEdit:focus, QPlainTextEdit:focus {{
            border: 2px solid {p.focus_ring};
        }}
        QComboBox, QLineEdit, QPlainTextEdit, QTextEdit {{
            background-color: {p.bg_surface};
            color: {p.text_primary};
            border: 1px solid {p.border_default};
            border-radius: 6px;
            padding: 6px 10px;
        }}
        QComboBox QAbstractItemView {{
            background-color: {p.bg_surface};
            color: {p.text_primary};
            selection-background-color: {p.accent_primary};
            selection-color: {p.accent_on};
        }}
        QProgressBar {{
            background-color: {p.bg_subtle};
            border: 1px solid {p.border_default};
            border-radius: 6px;
            text-align: center;
            color: {p.text_primary};
            min-height: 18px;
        }}
        QProgressBar::chunk {{
            background-color: {p.accent_primary};
            border-radius: 5px;
        }}
        QPushButton:disabled {{
            opacity: 0.5;
            color: {t["textMuted"]};
            background-color: {p.bg_subtle};
            border-color: {p.border_default};
        }}
        QStatusBar {{
            background-color: {p.bg_surface};
            border-top: 1px solid {p.border_default};
            color: {p.text_secondary};
        }}
        QGroupBox {{
            background-color: {p.bg_surface};
            border: 1px solid {p.border_default};
            border-radius: 10px;
            margin-top: 10px;
            padding: 12px;
            font-weight: 600;
        }}
        QGroupBox::title {{
            subcontrol-origin: margin;
            padding: 0 6px;
            color: {p.text_primary};
        }}
        QCheckBox, QRadioButton {{
            background: transparent;
            color: {p.text_primary};
            spacing: 8px;
        }}
        QTabWidget::pane {{
            border: 1px solid {p.border_default};
            border-radius: 8px;
            background: {p.bg_surface};
        }}
        QTabBar::tab {{
            background: {p.bg_subtle};
            color: {p.text_secondary};
            padding: 8px 14px;
            border-top-left-radius: 6px;
            border-top-right-radius: 6px;
            margin-right: 4px;
        }}
        QTabBar::tab:selected {{
            background: {p.accent_primary};
            color: {p.accent_on};
        }}
        """
        return base + extra
