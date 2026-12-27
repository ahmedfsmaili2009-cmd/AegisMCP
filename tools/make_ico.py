"""Render packaging/icon/aegis.svg to aegis.png (1024px) via QtSvg and pack PNG-in-ICO via struct."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from PyQt6.QtCore import QBuffer, QIODevice, Qt
from PyQt6.QtGui import QGuiApplication, QImage, QPainter
from PyQt6.QtSvg import QSvgRenderer

SIZES = (16, 24, 32, 48, 64, 128, 256)


def png_bytes(image: QImage) -> bytes:
    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buf, "PNG")
    data = bytes(buf.data())
    buf.close()
    return data


def pack_ico(images: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = bytearray()
    payload = bytearray()
    for size, data in images:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        payload += data
        offset += len(data)
    return header + bytes(entries) + bytes(payload)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    svg_path = root / "packaging" / "icon" / "aegis.svg"
    png_path = root / "packaging" / "icon" / "aegis.png"
    ico_path = root / "packaging" / "icon" / "aegis.ico"

    app = QGuiApplication.instance() or QGuiApplication(sys.argv)
    _ = app
    if svg_path.is_file() and not png_path.is_file():
        renderer = QSvgRenderer(str(svg_path))
        if not renderer.isValid():
            raise RuntimeError("Invalid SVG icon")
        canvas = QImage(1024, 1024, QImage.Format.Format_ARGB32_Premultiplied)
        canvas.fill(Qt.GlobalColor.transparent)
        painter = QPainter(canvas)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        renderer.render(painter)
        painter.end()
        if not canvas.save(str(png_path), "PNG"):
            raise RuntimeError("Failed to save PNG")
    src = QImage(str(png_path))
    if src.isNull():
        raise RuntimeError(f"Could not load {png_path}")

    frames: list[tuple[int, bytes]] = []
    for sz in SIZES:
        scaled = src.scaled(
            sz,
            sz,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        frames.append((sz, png_bytes(scaled)))

    ico_path.write_bytes(pack_ico(frames))
    print(f"Wrote {png_path} ({png_path.stat().st_size} B) and {ico_path} ({ico_path.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
