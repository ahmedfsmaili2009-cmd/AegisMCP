"""Accessible QPainter charts extending Smaili UI Kit with hover tooltips, distinct ROC styles, and table data."""

from __future__ import annotations

from collections.abc import Sequence

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QMouseEvent, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import QToolTip, QWidget

from aegis_app.ui_kit.pyqt6_charts import StudioBarChart

SERIES_COLORS = {
    "LR": "#0369A1",
    "RF": "#059669",
    "MLP": "#D97706",
}
DARK_SERIES_COLORS = {
    "LR": "#38BDF8",
    "RF": "#34D399",
    "MLP": "#FBBF24",
}
SERIES_STYLES = {
    "LR": Qt.PenStyle.SolidLine,
    "RF": Qt.PenStyle.DashLine,
    "MLP": Qt.PenStyle.DotLine,
}


class BarChart(StudioBarChart):
    """Extends StudioBarChart with scope caption, Y-axis units, value labels, and hover tooltips."""

    def __init__(
        self,
        labels: Sequence[str] = (),
        values: Sequence[float] = (),
        *,
        title: str = "Hits (H) by Model",
        accent_hex: str = "#0369A1",
        text_hex: str = "#0F172A",
        grid_hex: str = "#CBD5E1",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(labels, values, accent_hex=accent_hex, text_hex=text_hex, parent=parent)
        self._grid = QColor(grid_hex)
        self._caption = title
        self._unit = "Hits (H)"
        self._rects: list[tuple[QRectF, str, float]] = []
        self.setMouseTracking(True)
        self.setMinimumSize(280, 155)
        self.setAccessibleName(title)

    def set_scope_caption(self, caption: str, unit: str = "Hits (H)") -> None:
        self._caption = caption
        self._unit = unit
        self.setAccessibleName(caption)
        self.update()

    def set_lang(self, _lang: str = "en") -> None:
        self._bottom_caption = "AUC drop on shuffle (mean +/- 1 std; amber < 0)"
        self.update()

    def set_theme_colors(self, accent_hex: str, text_hex: str, grid_hex: str) -> None:
        self._grid = QColor(grid_hex)
        self.set_colors(accent_hex, text_hex)

    def to_table_rows(self) -> list[tuple[str, str]]:
        return [(lbl, f"{val:.4g}") for lbl, val in zip(self._labels, self._values, strict=False)]

    def paintEvent(self, _event: object) -> None:
        self._rects.clear()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        pad_left, pad_right, pad_top, pad_bottom = 52, 20, 42, 34
        usable_w = max(1, w - pad_left - pad_right)
        usable_h = max(1, h - pad_top - pad_bottom)

        painter.setPen(self._text)
        painter.drawText(QRectF(pad_left, 4, usable_w, 20), Qt.AlignmentFlag.AlignCenter, self._caption)

        if not self._values:
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "—")
            painter.end()
            return

        peak = max(self._values) or 1.0
        painter.setPen(QPen(self._grid, 1))
        painter.drawLine(pad_left, pad_top + usable_h, pad_left + usable_w, pad_top + usable_h)
        painter.drawLine(pad_left, pad_top, pad_left + usable_w, pad_top)
        painter.setPen(self._text)
        painter.drawText(QRectF(4, pad_top - 8, pad_left - 8, 18), Qt.AlignmentFlag.AlignRight, f"{peak:.0f}")
        painter.drawText(QRectF(4, pad_top + usable_h - 10, pad_left - 8, 18), Qt.AlignmentFlag.AlignRight, "0")

        n = len(self._values)
        slot_w = usable_w / n
        bar_w = max(16.0, min(80.0, slot_w * 0.52))
        for idx, val in enumerate(self._values):
            bar_h = (val / peak) * usable_h
            x = pad_left + idx * slot_w + (slot_w - bar_w) / 2.0
            y = pad_top + (usable_h - bar_h)
            rect = QRectF(x, y, bar_w, max(2.0, bar_h))
            label = self._labels[idx] if idx < len(self._labels) else str(idx)
            color = QColor(SERIES_COLORS.get(label, self._accent.name()))
            painter.setBrush(color)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(rect, 5.0, 5.0)
            self._rects.append((rect, label, val))

            painter.setPen(self._text)
            val_rect = QRectF(pad_left + idx * slot_w, max(pad_top - 20.0, y - 20.0), slot_w, 16.0)
            painter.drawText(val_rect, Qt.AlignmentFlag.AlignCenter, f"{val:.4g}")
            lbl_rect = QRectF(pad_left + idx * slot_w, h - pad_bottom + 6, slot_w, 22)
            painter.drawText(lbl_rect, Qt.AlignmentFlag.AlignCenter, label)
        painter.end()

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:
        if event is None:
            return
        pos = event.position()
        for rect, label, val in self._rects:
            if rect.contains(pos):
                QToolTip.showText(event.globalPosition().toPoint(), f"{label} ({self._unit}): {val:.4g}", self)
                return
        QToolTip.hideText()


class RocChart(QWidget):
    """Multi-model ROC plot separating overlapping curves via distinct line styles and offsets."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._curves: dict[str, list[list[float]]] = {}
        self._aucs: dict[str, float | None] = {}
        self._dark = False
        self._text = QColor("#0F172A")
        self._grid = QColor("#CBD5E1")
        self._plot_rect = QRectF()
        self._lang = "en"
        self.setMouseTracking(True)
        self.setMinimumSize(320, 270)
        self.setAccessibleName("ROC curve chart (TPR vs FPR)")

    def set_data(self, curves: dict[str, list[list[float]]], aucs: dict[str, float | None]) -> None:
        self._curves = curves
        self._aucs = aucs
        self.update()

    def set_lang(self, lang: str) -> None:
        self._lang = lang
        self.update()

    def set_theme_colors(self, *, dark: bool, text_hex: str, grid_hex: str) -> None:
        self._dark = dark
        self._text = QColor(text_hex)
        self._grid = QColor(grid_hex)
        self.update()

    def to_table_rows(self) -> list[tuple[str, str, str]]:
        rows = []
        for name in ("LR", "RF", "MLP"):
            auc = self._aucs.get(name)
            pts = len(self._curves.get(name, []))
            rows.append((name, "—" if auc is None else f"{auc:.6f}", str(pts)))
        return rows

    def paintEvent(self, _event: object) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        left, top, right, bottom = 52, 28, 20, 44
        pw, ph = max(10, w - left - right), max(10, h - top - bottom)
        self._plot_rect = QRectF(left, top, pw, ph)

        painter.setPen(QPen(self._grid, 1))
        for step in (0.0, 0.25, 0.5, 0.75, 1.0):
            gx = left + step * pw
            gy = top + (1.0 - step) * ph
            painter.drawLine(QPointF(gx, top), QPointF(gx, top + ph))
            painter.drawLine(QPointF(left, gy), QPointF(left + pw, gy))
            painter.setPen(self._text)
            painter.drawText(QRectF(4, gy - 9, left - 8, 18), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{step:.2f}")
            painter.drawText(QRectF(gx - 18, top + ph + 4, 36, 18), Qt.AlignmentFlag.AlignCenter, f"{step:.2f}")
            painter.setPen(QPen(self._grid, 1))

        painter.setPen(QPen(self._grid, 1.2, Qt.PenStyle.DashLine))
        painter.drawLine(QPointF(left, top + ph), QPointF(left + pw, top))

        palette = DARK_SERIES_COLORS if self._dark else SERIES_COLORS
        # Tiny vertical pixel offsets (-1.5, 0, +1.5) + distinct dash patterns separate identical curves.
        offsets = {"LR": -1.5, "RF": 0.0, "MLP": 1.5}
        legend_x = left + pw - 165
        legend_y = top + ph - 72
        for idx, name in enumerate(("LR", "RF", "MLP")):
            pts = self._curves.get(name, [])
            color = QColor(palette[name])
            style = SERIES_STYLES[name]
            dy = offsets[name]
            if len(pts) >= 2:
                path = QPainterPath()
                for i, (fpr, tpr) in enumerate(pts):
                    px = left + float(fpr) * pw
                    py = top + (1.0 - float(tpr)) * ph + dy
                    if i == 0:
                        path.moveTo(px, py)
                    else:
                        path.lineTo(px, py)
                pen = QPen(color, 2.5, style)
                painter.setPen(pen)
                painter.drawPath(path)
            auc = self._aucs.get(name)
            auc_str = "n/a" if auc is None else f"{auc:.4f}"
            ly = legend_y + idx * 20
            painter.setPen(QPen(color, 2.6, style))
            painter.drawLine(QPointF(legend_x, ly + 8), QPointF(legend_x + 22, ly + 8))
            painter.setPen(self._text)
            painter.drawText(QRectF(legend_x + 28, ly, 134, 18), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, f"{name} (AUC {auc_str})")

        painter.setPen(self._text)
        x_lbl = "False Positive Rate (FPR)"
        t_lbl = "TPR vs FPR (ROC - solid=LR, dash=RF, dot=MLP)"
        painter.drawText(QRectF(left, h - 20, pw, 18), Qt.AlignmentFlag.AlignCenter, x_lbl)
        painter.drawText(QRectF(left, 4, pw, 18), Qt.AlignmentFlag.AlignCenter, t_lbl)
        painter.end()

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:
        if event is None or not self._plot_rect.contains(event.position()):
            QToolTip.hideText()
            return
        pos = event.position()
        fpr_q = (pos.x() - self._plot_rect.left()) / self._plot_rect.width()
        parts = []
        for name in ("LR", "RF", "MLP"):
            pts = self._curves.get(name, [])
            if not pts:
                continue
            nearest = min(pts, key=lambda pt: abs(float(pt[0]) - fpr_q))
            parts.append(f"{name}: TPR={float(nearest[1]):.3f} @ FPR={float(nearest[0]):.3f}")
        if parts:
            QToolTip.showText(event.globalPosition().toPoint(), "\n".join(parts), self)


class ImportanceChart(QWidget):
    """Horizontal permutation-importance bars with ±1 std whiskers and negative-value highlighting."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[tuple[str, float, float]] = []
        self._accent = QColor("#0369A1")
        self._text = QColor("#0F172A")
        self._grid = QColor("#CBD5E1")
        self._rects: list[tuple[QRectF, str, float, float]] = []
        self._bottom_caption = "AUC drop on shuffle (mean ± 1 std; amber < 0)"
        self.setMouseTracking(True)
        self.setMinimumSize(320, 270)
        self.setAccessibleName("Permutation importance chart (AUC drop ± std)")

    def set_data(self, values_map: dict[str, dict[str, object]]) -> None:
        items = []
        for feat, info in values_map.items():
            mean = float(info.get("mean", 0.0))  # type: ignore[arg-type]
            std = float(info.get("std", 0.0))  # type: ignore[arg-type]
            items.append((feat, mean, std))
        items.sort(key=lambda t: abs(t[1]), reverse=True)
        self._items = items
        self.update()

    def set_lang(self, _lang: str = "en") -> None:
        self._bottom_caption = "AUC drop on shuffle (mean +/- 1 std; amber < 0)"
        self.update()

    def set_theme_colors(self, accent_hex: str, text_hex: str, grid_hex: str) -> None:
        self._accent = QColor(accent_hex)
        self._text = QColor(text_hex)
        self._grid = QColor(grid_hex)
        self.update()

    def to_table_rows(self) -> list[tuple[str, str, str]]:
        return [(f, f"{m:.6f}", f"{s:.6f}") for f, m, s in self._items]

    def paintEvent(self, _event: object) -> None:
        self._rects.clear()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self._items:
            painter.setPen(self._text)
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "—")
            painter.end()
            return
        w, h = self.width(), self.height()
        label_w = 104
        right_pad = 78
        top_pad, bottom_pad = 14, 24
        usable_w = max(20, w - label_w - right_pad)
        usable_h = max(20, h - top_pad - bottom_pad)
        lo = min(0.0, *(m - s for _, m, s in self._items))
        hi = max(0.001, *(m + s for _, m, s in self._items))
        span = (hi - lo) or 1.0
        zero_x = label_w + ((0.0 - lo) / span) * usable_w
        row_h = usable_h / len(self._items)
        bar_h = max(10.0, min(22.0, row_h * 0.56))

        painter.setPen(QPen(self._grid, 1))
        painter.drawLine(QPointF(zero_x, top_pad), QPointF(zero_x, top_pad + usable_h))

        for i, (feat, mean, std) in enumerate(self._items):
            cy = top_pad + (i + 0.5) * row_h
            x_val = label_w + ((mean - lo) / span) * usable_w
            bx = min(zero_x, x_val)
            bw = max(2.0, abs(x_val - zero_x))
            rect = QRectF(bx, cy - bar_h / 2.0, bw, bar_h)
            painter.setBrush(self._accent if mean >= 0 else QColor("#D97706"))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(rect, 3.0, 3.0)

            wx1 = label_w + ((mean - std - lo) / span) * usable_w
            wx2 = label_w + ((mean + std - lo) / span) * usable_w
            painter.setPen(QPen(self._text, 1.4))
            painter.drawLine(QPointF(wx1, cy), QPointF(wx2, cy))
            painter.drawLine(QPointF(wx1, cy - 4), QPointF(wx1, cy + 4))
            painter.drawLine(QPointF(wx2, cy - 4), QPointF(wx2, cy + 4))

            painter.drawText(QRectF(4, cy - row_h / 2, label_w - 10, row_h), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, feat)
            painter.drawText(QRectF(w - right_pad + 6, cy - row_h / 2, right_pad - 8, row_h), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, f"{mean:+.4f}")
            self._rects.append((QRectF(label_w, cy - row_h / 2, usable_w, row_h), feat, mean, std))

        painter.setPen(self._text)
        painter.drawText(QRectF(8, h - 20, w - 16, 18), Qt.AlignmentFlag.AlignCenter, self._bottom_caption)
        painter.end()

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:
        if event is None:
            return
        pos = event.position()
        for rect, feat, mean, std in self._rects:
            if rect.contains(pos):
                QToolTip.showText(event.globalPosition().toPoint(), f"{feat}: {mean:+.6f} ± {std:.6f}", self)
                return
        QToolTip.hideText()
