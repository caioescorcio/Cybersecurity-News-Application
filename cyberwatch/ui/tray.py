"""The icon next to the clock. It never shows messages."""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QMenu, QSystemTrayIcon


class Tray(QSystemTrayIcon):
    toggle_requested = Signal()
    refresh_requested = Signal()
    pause_toggled = Signal(bool)
    critical_requested = Signal()
    settings_requested = Signal()
    quit_requested = Signal()

    def __init__(self, icon: QIcon, *, paused: bool, parent: QObject | None = None) -> None:
        super().__init__(icon, parent)
        self._menu = QMenu()
        self._menu.addAction("Show or hide the window", self.toggle_requested.emit)
        self._menu.addSeparator()
        self._menu.addAction("Refresh now", self.refresh_requested.emit)
        pause = self._menu.addAction("Pause automatic refresh")
        pause.setCheckable(True)
        pause.setChecked(paused)
        pause.toggled.connect(self.pause_toggled)
        self._menu.addAction("Show critical only", self.critical_requested.emit)
        self._menu.addSeparator()
        self._menu.addAction("Settings…", self.settings_requested.emit)
        self._menu.addAction("Quit", self.quit_requested.emit)
        self.setContextMenu(self._menu)
        self.set_status("")
        self.activated.connect(self._on_activated)

    def set_status(self, text: str) -> None:
        self.setToolTip(f"CyberWatch\n{text}" if text else "CyberWatch")

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason is QSystemTrayIcon.ActivationReason.Trigger:
            self.toggle_requested.emit()
