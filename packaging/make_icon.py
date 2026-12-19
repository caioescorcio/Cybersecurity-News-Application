"""Draw the app icon in the formats that Windows and Linux want.

Usage: python packaging/make_icon.py FOLDER
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QBuffer, QIODevice, QSize, Qt  # noqa: E402
from PySide6.QtGui import QGuiApplication, QImage, QPainter  # noqa: E402
from PySide6.QtSvg import QSvgRenderer  # noqa: E402

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def png(renderer: QSvgRenderer, size: int) -> bytes:
    image = QImage(QSize(size, size), QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def ico(pictures: dict[int, bytes]) -> bytes:
    """An .ico is a small table followed by the pictures. Qt writes only one size."""
    header = struct.pack("<HHH", 0, 1, len(pictures))
    table, offset = b"", len(header) + 16 * len(pictures)
    for size, data in pictures.items():
        side = size % 256  # 256 is written as 0.
        table += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return header + table + b"".join(pictures.values())


def main() -> int:
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    app = QGuiApplication([])
    svg = Path(__file__).parents[1] / "cyberwatch" / "ui" / "icon.svg"
    renderer = QSvgRenderer(str(svg))
    if not renderer.isValid():
        print(f"{svg} cannot be read", file=sys.stderr)
        return 1
    pictures = {size: png(renderer, size) for size in SIZES}
    (folder / "cyberwatch.ico").write_bytes(ico(pictures))
    (folder / "cyberwatch.png").write_bytes(pictures[256])
    del app
    return 0


if __name__ == "__main__":
    sys.exit(main())
