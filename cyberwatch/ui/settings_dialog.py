"""Settings of the application."""

from __future__ import annotations

import logging

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from cyberwatch import platform_utils
from cyberwatch.core.db import Database
from cyberwatch.core.pipeline import WATCHLIST_SETTING
from cyberwatch.core.secrets import ApiKey, SecretError, get_key, set_key
from cyberwatch.core.settings import check_proxy, load_settings, save_settings

log = logging.getLogger(__name__)


class SettingsDialog(QDialog):
    """Saves when accepted. Then tells what the window has to react to."""

    def __init__(self, db: Database, *, has_tray: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setMinimumWidth(520)
        self._db = db
        self.settings = load_settings(db)
        self._watchlist_before: list[str] = db.get_setting(WATCHLIST_SETTING, [])
        self.watchlist_changed = False
        self.proxy_changed = False

        tabs = QTabWidget()
        tabs.addTab(self._build_general(has_tray), "General")
        tabs.addTab(self._build_watchlist(), "Watchlist")
        tabs.addTab(self._build_network(), "Network and keys")
        self._error = QLabel()
        self._error.setObjectName("error")
        self._error.setWordWrap(True)
        self._error.hide()
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(tabs)
        layout.addWidget(self._error)
        layout.addWidget(buttons)

    def _build_general(self, has_tray: bool) -> QWidget:
        page, form = _page()
        self._interval = QSpinBox(maximum=24 * 60, singleStep=15, suffix=" minutes")
        self._interval.setSpecialValueText("Never")
        self._interval.setValue(self.settings.refresh_minutes)
        form.addRow("Refresh every", self._interval)
        self._retention = QSpinBox(maximum=3650, singleStep=30, suffix=" days")
        self._retention.setSpecialValueText("Never")
        self._retention.setValue(self.settings.retention_days)
        form.addRow("Delete items older than", self._retention)
        form.addRow("", _hint("Starred items and items with notes are always kept."))
        self._close = QCheckBox("Keep running next to the clock when the window is closed")
        self._close.setChecked(self.settings.close_to_tray and has_tray)
        self._close.setEnabled(has_tray)
        form.addRow("", self._close)
        if not has_tray:
            form.addRow("", _hint("This desktop has no place for icons of running programs."))
        self._startup = QCheckBox("Start with the computer, without showing the window")
        self._starts_now = platform_utils.starts_at_login()
        self._startup.setChecked(self._starts_now)
        form.addRow("", self._startup)
        return page

    def _build_watchlist(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(
            _hint(
                "Vendors, products and words that matter to you, one on each line. Stories "
                "that mention them get a higher score."
            )
        )
        self._watchlist = QPlainTextEdit("\n".join(self._watchlist_before))
        self._watchlist.setPlaceholderText("Fortinet\nExchange Server\nhospital")
        self._watchlist.setAccessibleName("Watchlist")
        layout.addWidget(self._watchlist)
        return page

    def _build_network(self) -> QWidget:
        page, form = _page()
        self._proxy = QLineEdit(self.settings.proxy)
        self._proxy.setPlaceholderText("As configured in the system")
        form.addRow("Proxy", self._proxy)
        self._keys: dict[ApiKey, QLineEdit] = {}
        for key, label in ((ApiKey.NVD, "NVD API key"), (ApiKey.GITHUB, "GitHub token")):
            edit = QLineEdit(get_key(key) or "")
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            edit.setPlaceholderText("Optional")
            self._keys[key] = edit
            form.addRow(label, edit)
        self._known_keys = {key: edit.text() for key, edit in self._keys.items()}
        form.addRow(
            "",
            _hint(
                "Both are free and optional. With an NVD key, CVE details arrive faster. A "
                "GitHub token needs no permissions at all, and only raises the request limit. "
                "They are kept in the credential store of your system."
            ),
        )
        return page

    def _save(self) -> None:
        proxy = self._proxy.text().strip()
        if problem := check_proxy(proxy):
            self._show_error(problem)
            return
        try:
            for key, edit in self._keys.items():
                if (value := edit.text().strip()) != self._known_keys[key]:
                    set_key(key, value)
                    self._known_keys[key] = value
            if self._startup.isChecked() != self._starts_now:
                platform_utils.set_start_at_login(self._startup.isChecked())
        except (SecretError, OSError) as exc:
            log.warning("Settings not saved", exc_info=True)
            self._show_error(str(exc))
            return
        self.proxy_changed = proxy != self.settings.proxy
        self.settings.proxy = proxy
        self.settings.refresh_minutes = self._interval.value()
        self.settings.retention_days = self._retention.value()
        if self._close.isEnabled():
            self.settings.close_to_tray = self._close.isChecked()
        save_settings(self._db, self.settings)
        lines = (line.strip() for line in self._watchlist.toPlainText().splitlines())
        terms = list(dict.fromkeys(line for line in lines if line))
        self.watchlist_changed = terms != self._watchlist_before
        self._db.set_setting(WATCHLIST_SETTING, terms)
        self.accept()

    def _show_error(self, text: str) -> None:
        self._error.setText(text)
        self._error.show()


def _page() -> tuple[QWidget, QFormLayout]:
    page = QWidget()
    form = QFormLayout(page)
    form.setContentsMargins(14, 14, 14, 14)
    form.setVerticalSpacing(10)
    return page, form


def _hint(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("muted")
    label.setWordWrap(True)
    return label
