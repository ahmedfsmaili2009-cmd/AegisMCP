# Vendored from Smaili UI Kit v1.0.0 (smaili-python-studio-pro design-library).
"""Smaili UI Kit v1.0.0 — Zero-dependency PyQt6 Data Visualization Widgets (Bar Chart & Sparkline)."""

from __future__ import annotations

from collections.abc import Sequence

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import QWidget


class StudioBarChart(QWidget):
    """Accessible, theme-aware horizontal/vertical bar chart rendered cleanly with QPainter."""

    def __init__(
        self,
        labels: Sequence[str],
        values: Sequence[float],
        *,
        accent_hex: str = "#0369A1",
        text_hex: str = "#0F172A",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._labels = list(labels)
        self._values = [max(0.0, float(v)) for v in values]
        self._accent = QColor(accent_hex)
        self._text = QColor(text_hex)
        self.setMinimumSize(260, 160)
        self.setAccessibleName("Bar chart")

    def set_data(self, labels: Sequence[str], values: Sequence[float]) -> None:
        self._labels = list(labels)
        self._values = [max(0.0, float(v)) for v in values]
        self.update()

    def set_colors(self, accent_hex: str, text_hex: str) -> None:
        self._accent = QColor(accent_hex)
        self._text = QColor(text_hex)
        self.update()

    def paintEvent(self, _event: object) -> None:
        if not self._values:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        pad_x, pad_top, pad_bottom = 16, 16, 28
        usable_w = max(1, w - 2 * pad_x)
        usable_h = max(1, h - pad_top - pad_bottom)
        peak = max(self._values) or 1.0
        n = len(self._values)
        slot_w = usable_w / n
        bar_w = max(8.0, slot_w * 0.56)

        for idx, val in enumerate(self._values):
            bar_h = (val / peak) * usable_h
            x = pad_x + idx * slot_w + (slot_w - bar_w) / 2.0
            y = pad_top + (usable_h - bar_h)
            painter.setBrush(self._accent)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(QRectF(x, y, bar_w, bar_h), 4.0, 4.0)

            if idx < len(self._labels):
                painter.setPen(self._text)
                lbl_rect = QRectF(pad_x + idx * slot_w, h - pad_bottom + 4, slot_w, 20)
                painter.drawText(lbl_rect, Qt.AlignmentFlag.AlignCenter, self._labels[idx])
        painter.end()


class StudioSparkline(QWidget):
    """Compact KPI trend sparkline widget."""

    def __init__(self, points: Sequence[float], *, accent_hex: str = "#0369A1", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._points = [float(p) for p in points]
        self._accent = QColor(accent_hex)
        self.setMinimumSize(140, 44)
        self.setAccessibleName("Trend sparkline")

    def paintEvent(self, _event: object) -> None:
        if len(self._points) < 2:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        lo, hi = min(self._points), max(self._points)
        span = (hi - lo) or 1.0
        pad = 6.0
        w = max(1.0, self.width() - 2 * pad)
        h = max(1.0, self.height() - 2 * pad)
        step = w / (len(self._points) - 1)

        path = QPainterPath()
        for idx, val in enumerate(self._points):
            x = pad + idx * step
            y = pad + h - ((val - lo) / span) * h
            if idx == 0:
                path.moveTo(QPointF(x, y))
            else:
                path.lineTo(QPointF(x, y))
        painter.setPen(QPen(self._accent, 2.2))
        painter.drawPath(path)
        painter.end()
