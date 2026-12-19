"""Colours of the dark and light themes."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from cyberwatch.core.models import Level

#: Background and text of each level. The same in both themes.
LEVEL_COLORS = {
    Level.CRITICAL: ("#c92a2f", "#ffffff"),
    Level.HIGH: ("#b8520a", "#ffffff"),
    Level.MEDIUM: ("#e0ac1b", "#1b1b1b"),
    Level.LOW: ("#2a72ad", "#ffffff"),
    Level.INFO: ("#626c79", "#ffffff"),
}


@dataclass(frozen=True, slots=True)
class Theme:
    name: str
    background: str
    panel: str
    card: str
    hover: str
    selected: str
    border: str
    scroll: str
    text: str
    muted: str
    accent: str
    danger: str
    danger_chip: str


DARK = Theme(
    name="dark", background="#12151a", panel="#181c23", card="#1c212a", hover="#232a35",
    selected="#28374a", border="#2b323d", scroll="#3a4452", text="#e6e9ee", muted="#9aa4b2",
    accent="#5aa9e6", danger="#ff8a8d", danger_chip="#47201f",
)  # fmt: skip
LIGHT = Theme(
    name="light", background="#f3f5f8", panel="#ffffff", card="#ffffff", hover="#eaf0f6",
    selected="#d8e8f7", border="#d3dae2", scroll="#b8c2cd", text="#1b2230", muted="#566171",
    accent="#1667a8", danger="#b3261e", danger_chip="#fbe3e1",
)  # fmt: skip
THEMES = {theme.name: theme for theme in (DARK, LIGHT)}


def apply_theme(app: QApplication, theme: Theme) -> None:
    palette = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window, theme.background),
        (QPalette.ColorRole.Base, theme.card),
        (QPalette.ColorRole.AlternateBase, theme.panel),
        (QPalette.ColorRole.Button, theme.card),
        (QPalette.ColorRole.WindowText, theme.text),
        (QPalette.ColorRole.Text, theme.text),
        (QPalette.ColorRole.ButtonText, theme.text),
        (QPalette.ColorRole.ToolTipBase, theme.panel),
        (QPalette.ColorRole.ToolTipText, theme.text),
        (QPalette.ColorRole.PlaceholderText, theme.muted),
        (QPalette.ColorRole.Highlight, theme.accent),
        (QPalette.ColorRole.HighlightedText, theme.background),
        (QPalette.ColorRole.Link, theme.accent),
    ):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    folder = Path(__file__).parent  # Style sheets can only refer to real files.
    template = (folder / "theme.qss").read_text("utf-8")
    values = asdict(theme) | {"check": LIGHT.accent, "images": folder.as_posix()}
    app.setStyleSheet(
        re.sub(r"@(\w+)", lambda m: values.get(m[1], m[0]), template.split("*/", 1)[1])
    )
