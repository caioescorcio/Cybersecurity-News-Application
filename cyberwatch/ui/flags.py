"""Small flags, drawn here because Windows has no flag emoji."""

from __future__ import annotations

from functools import cache

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

WIDTH, HEIGHT = 21, 14

_STAR = "M0-1 .59.81-.95-.31H.95L-.59.81z"
_DRAWINGS = {
    "FR": '<path fill="#fff" d="M0 0h21v14H0z"/><path fill="#1f3f95" d="M0 0h7v14H0z"/>'
    '<path fill="#d8303a" d="M14 0h7v14h-7z"/>',
    "DE": '<path d="M0 0h21v14H0z"/><path fill="#d00" d="M0 4.7h21V14H0z"/>'
    '<path fill="#fc0" d="M0 9.3h21V14H0z"/>',
    "UK": '<path fill="#1f3a7a" d="M0 0h21v14H0z"/>'
    '<path stroke="#fff" stroke-width="2.8" d="m0 0 21 14M21 0 0 14"/>'
    '<path stroke="#c8102e" stroke-width="1.1" d="m0 0 21 14M21 0 0 14"/>'
    '<path stroke="#fff" stroke-width="4.6" d="M10.5 0v14M0 7h21"/>'
    '<path stroke="#c8102e" stroke-width="2.6" d="M10.5 0v14M0 7h21"/>',
    "US": '<path fill="#fff" d="M0 0h21v14H0z"/>'
    '<path stroke="#b5273a" stroke-width="1.08" d="M0 .54h21M0 2.7h21M0 4.85h21M0 7h21M0 9.15h21'
    'M0 11.3h21M0 13.46h21"/><path fill="#33417a" d="M0 0h9.5v7.5H0z"/>'
    '<g fill="#fff"><circle cx="2" cy="2" r=".6"/><circle cx="4.7" cy="2" r=".6"/>'
    '<circle cx="7.4" cy="2" r=".6"/><circle cx="3.3" cy="3.8" r=".6"/>'
    '<circle cx="6" cy="3.8" r=".6"/><circle cx="2" cy="5.6" r=".6"/>'
    '<circle cx="4.7" cy="5.6" r=".6"/><circle cx="7.4" cy="5.6" r=".6"/></g>',
    "BR": '<path fill="#1a9447" d="M0 0h21v14H0z"/><path fill="#fddc1f" d="m10.5 1.6 8.6 5.4'
    '-8.6 5.4L1.9 7z"/><circle cx="10.5" cy="7" r="3" fill="#233a7c"/>'
    '<path stroke="#fff" stroke-width=".6" fill="none" d="M7.7 6.2q3 0 5.4 1.9"/>',
    "CN": '<path fill="#de2910" d="M0 0h21v14H0z"/>'
    f'<path fill="#ffde00" transform="translate(4.2 4.4) scale(2.5)" d="{_STAR}"/>'
    '<g fill="#ffde00"><circle cx="8.3" cy="1.8" r=".7"/><circle cx="9.8" cy="3.6" r=".7"/>'
    '<circle cx="9.8" cy="5.8" r=".7"/><circle cx="8.3" cy="7.5" r=".7"/></g>',
    "CA": '<path fill="#fff" d="M0 0h21v14H0z"/>'
    '<path fill="#d52b1e" d="M0 0h5.2v14H0zM15.8 0H21v14h-5.2z"/>'
    '<path fill="#d52b1e" d="m10.5 2 .9 1.7 1-.5-.4 2.4 1.2-1.1.3.8 1.6-.2-.6 1.5.7.4-2.5 2.1'
    '.3 1-2.2-.4v2.1h-.6V9.700l-2.2.4.3-1L5.800 7l.7-.4-.6-1.500 1.600.2.3-.8 1.200 1.100'
    '-.4-2.400 1 .5z"/>',
    "INTL": '<path fill="#3d5a80" d="M0 0h21v14H0z"/><g fill="none" stroke="#e6eef7" '
    'stroke-width=".8"><circle cx="10.5" cy="7" r="5"/><ellipse cx="10.5" cy="7" rx="2.2" ry="5"/>'
    '<path d="M5.500 7h10M6.300 4.400h8.400M6.300 9.600h8.400"/></g>',
}


@cache
def flag(country: str, ratio: float = 1.0) -> QPixmap:
    """Flag of a country code, sharp at the given pixel ratio."""
    pixmap = QPixmap(round(WIDTH * ratio), round(HEIGHT * ratio))
    pixmap.fill(Qt.GlobalColor.transparent)
    drawing = _DRAWINGS.get(country, _DRAWINGS["INTL"])
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 21 14">{drawing}</svg>'
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode())).render(painter, QRectF(pixmap.rect()))
    painter.end()
    pixmap.setDevicePixelRatio(ratio)
    return pixmap
