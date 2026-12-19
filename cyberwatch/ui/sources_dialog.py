"""Manages the sources and shows how each one is doing."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from cyberwatch.core.config import ConfigError, load_sources, parse_source
from cyberwatch.core.db import Database, SourceHealth
from cyberwatch.core.discover import Feed, discover_feeds
from cyberwatch.core.models import (
    LANGUAGE_NAMES,
    Category,
    Country,
    FetchResult,
    FetchStatus,
    SourceConfig,
    SourceType,
)
from cyberwatch.core.opml import OpmlError, export_opml, parse_opml
from cyberwatch.core.refresh import refresh
from cyberwatch.core.settings import load_settings
from cyberwatch.core.source_editor import SourceEditor, new_id, to_entry
from cyberwatch.ui.filters_panel import CATEGORY_NAMES, COUNTRY_NAMES
from cyberwatch.ui.item_list import relative_time
from cyberwatch.ui.theme import Theme
from cyberwatch.ui.workers import TaskWorker

_COLUMNS = ["Source", "Country", "Category", "Health", "Last success", "Items", "Details"]


def health_of(source: SourceConfig, health: SourceHealth | None) -> tuple[str, str]:
    """A word for the state of a source, and the details."""
    if not source.enabled:
        return "Off", source.note
    if health is None:
        return "Not tried yet", source.note
    if health.consecutive_failures:
        times = health.consecutive_failures
        count = f" ({times} times in a row)" if times > 1 else ""
        return "Failing", health.last_error + count
    if not health.item_count:
        return "Empty", "It answered, but without any item."
    return "Working", source.note


def describe_test(result: FetchResult) -> str:
    """The outcome of a test, for people."""
    if result.status is FetchStatus.ERROR:
        return f"It does not work: {result.error}"
    if not result.items:
        return "It answers, but there is no item in it."
    newest = f", the newest from {relative_time(result.newest)}" if result.newest else ""
    lines = [f"It works: {len(result.items)} items{newest}."]
    lines += [f"• {item.title[:90]}" for item in result.items[:3]]
    return "\n".join([*lines, *(f"Note: {w}" for w in result.warnings)])


class _NetworkDialog(QDialog):
    """A dialog that can do one thing at a time on the network."""

    def __init__(self, proxy: str, parent: QWidget | None) -> None:
        super().__init__(parent)
        self._proxy = proxy
        self._worker: TaskWorker | None = None

    def _run(self, action: object, then: object) -> None:
        if self._worker:
            return
        worker = TaskWorker(action, self._proxy, self)  # type: ignore[arg-type]
        worker.succeeded.connect(then)
        worker.failed.connect(self._on_failure)
        worker.finished.connect(self._on_finished)
        self._worker = worker
        self._set_busy(True)
        worker.start()

    def _test(self, source: SourceConfig) -> None:
        self._run(
            lambda http: refresh([source], http=http),
            lambda results: self._report(describe_test(results[0])),
        )

    def _on_finished(self) -> None:
        self._worker = None
        self._set_busy(False)

    def _on_failure(self, error: str) -> None:
        self._report(error)

    def _report(self, text: str) -> None:
        raise NotImplementedError

    def _set_busy(self, busy: bool) -> None:
        raise NotImplementedError

    def done(self, result: int) -> None:
        if self._worker:  # The requests have time limits, so this ends.
            self.setCursor(Qt.CursorShape.WaitCursor)
            self._worker.wait()
        super().done(result)


class SourceForm(_NetworkDialog):
    """Adds or edits one source."""

    def __init__(
        self,
        source: SourceConfig | None,
        taken: Sequence[SourceConfig],
        proxy: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(proxy, parent)
        self.setWindowTitle("Edit source" if source else "Add source")
        self.setMinimumWidth(560)
        self._source = source
        self._taken = taken
        self.result_source: SourceConfig | None = None

        self._url = QLineEdit(source.url if source else "")
        self._url.setPlaceholderText("Address of the feed, or of the web site")
        self._find = QPushButton("Discover feed")
        self._find.setToolTip("Look for the feeds that a web site announces")
        self._find.clicked.connect(self._discover)
        address = QHBoxLayout()
        address.addWidget(self._url, 1)
        address.addWidget(self._find)
        self._feeds = QComboBox()
        self._feeds.activated.connect(self._choose_feed)
        self._name = QLineEdit(source.name if source else "")
        self._country = _combo(COUNTRY_NAMES, source.country if source else Country.INTL)
        self._language = _combo(LANGUAGE_NAMES, source.language if source else "en")
        self._category = _combo(CATEGORY_NAMES, source.category if source else Category.NEWS)
        self._trust = QSpinBox(minimum=1, maximum=5, value=source.trust_level if source else 3)
        self._trust.setToolTip("5 is an authority, 1 is a rumour. It weighs in the score.")
        self._minutes = QSpinBox(
            minimum=15, maximum=10080, singleStep=15, suffix=" minutes",
            value=source.refresh_minutes if source else 60,
        )  # fmt: skip
        self._pattern = QLineEdit((source.include_pattern or "") if source else "")
        self._pattern.setPlaceholderText("Everything")
        self._pattern.setToolTip("A regular expression over the address, title and summary")
        self._articles = QCheckBox("Open the page of each item to read the whole article")
        self._articles.setChecked(source.full_text if source else True)

        form = QFormLayout()
        form.setVerticalSpacing(9)
        form.addRow("Address", address)
        form.addRow("Feeds found", self._feeds)
        form.addRow("Name", self._name)
        form.addRow("Country", self._country)
        form.addRow("Language", self._language)
        form.addRow("Category", self._category)
        form.addRow("Trust, 1 to 5", self._trust)
        form.addRow("Refresh at most every", self._minutes)
        form.addRow("Only items matching", self._pattern)
        form.addRow("", self._articles)
        self._form = form
        form.setRowVisible(self._feeds, False)

        self._message = QLabel()
        self._message.setWordWrap(True)
        self._message.setTextFormat(Qt.TextFormat.PlainText)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        self._try = buttons.addButton("Test", QDialogButtonBox.ButtonRole.ActionRole)
        self._try.clicked.connect(self._on_test)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(self._message)
        layout.addWidget(buttons)

    def _build_source(self) -> SourceConfig | None:
        """The source as filled in. Explains what is wrong, and returns None, if invalid."""
        url, name = self._url.text().strip(), self._name.text().strip()
        if url and "://" not in url:
            url = "https://" + url
        name = name or urlsplit(url).netloc
        old = self._source
        others = [s for s in self._taken if not old or s.id != old.id]
        if any(s.url == url for s in others):
            self._report("There is already a source with this address.")
            return None
        entry = to_entry(old) if old else {"type": str(SourceType.RSS)}
        entry |= {
            "id": old.id if old else new_id(name, {s.id for s in others}),
            "name": name,
            "url": url,
            "country": self._country.currentData(),
            "language": self._language.currentData(),
            "category": self._category.currentData(),
            "trust_level": self._trust.value(),
            "refresh_minutes": self._minutes.value(),
            "full_text": self._articles.isChecked(),
            "include_pattern": self._pattern.text().strip() or None,
        }
        try:
            return parse_source(entry)
        except ConfigError as exc:
            self._report(str(exc).partition(": ")[2] or str(exc))
            return None

    def _on_test(self) -> None:
        if source := self._build_source():
            self._report("Trying…")
            self._test(source)

    def _discover(self) -> None:
        url = self._url.text().strip()
        if not url:
            self._report("Write the address of the web site first.")
            return
        if "://" not in url:
            url = "https://" + url
        self._report("Looking for feeds…")
        self._run(lambda http: discover_feeds(http, url), self._on_feeds)

    def _on_feeds(self, feeds: list[Feed]) -> None:
        if not feeds:
            self._report("This page does not announce any feed.")
            return
        self._feeds.clear()
        for feed in feeds:
            self._feeds.addItem(f"{feed.title or 'Feed'}: {feed.url}", feed)
        self._form.setRowVisible(self._feeds, len(feeds) > 1)
        self._choose_feed()
        self._report(f"{len(feeds)} feeds found." if len(feeds) > 1 else "Feed found.")

    def _choose_feed(self) -> None:
        feed: Feed = self._feeds.currentData()
        self._url.setText(feed.url)
        if not self._name.text().strip():
            self._name.setText(feed.title)

    def _save(self) -> None:
        if source := self._build_source():
            self.result_source = source
            self.accept()

    def _report(self, text: str) -> None:
        self._message.setText(text)

    def _set_busy(self, busy: bool) -> None:
        self._find.setEnabled(not busy)
        self._try.setEnabled(not busy)


class SourcesDialog(_NetworkDialog):
    """The list of sources. Every change is saved at once."""

    def __init__(
        self, db: Database, path: Path, theme: Theme, parent: QWidget | None = None
    ) -> None:
        super().__init__(load_settings(db).proxy, parent)
        self.setWindowTitle("Sources")
        self.resize(1080, 640)
        self._path = path
        self._theme = theme
        self._health = db.load_health()
        self._editor = SourceEditor(path)
        self._sources: list[SourceConfig] = []
        self._loading = False
        #: Whether the window has to load the sources again.
        self.changed = False

        self._find = QLineEdit(placeholderText="Find a source, or a state such as “failing”")
        self._find.setClearButtonEnabled(True)
        self._find.textChanged.connect(self._hide_rows)
        self._table = QTableWidget(0, len(_COLUMNS))
        self._table.setHorizontalHeaderLabels(_COLUMNS)
        self._table.verticalHeader().hide()
        self._table.setShowGrid(False)
        self._table.setWordWrap(False)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        header = self._table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self._table.itemSelectionChanged.connect(self._update_buttons)
        self._table.itemChanged.connect(self._on_checked)
        self._table.cellDoubleClicked.connect(lambda *_: self._edit())

        self._message = QLabel("Untick a source to stop fetching it.")
        self._message.setWordWrap(True)
        self._message.setTextFormat(Qt.TextFormat.PlainText)
        self._message.setMinimumHeight(54)
        self._message.setAlignment(Qt.AlignmentFlag.AlignTop)
        row = QHBoxLayout()
        self._add_button = _button("Add source…", self._add, row)
        self._edit_button = _button("Edit…", self._edit, row)
        self._test_button = _button("Test", self._on_test, row)
        self._remove_button = _button("Remove", self._remove, row)
        row.addStretch()
        _button("Import OPML…", self._import, row)
        _button("Export OPML…", self._export, row)
        _button("Close", self.accept, row)
        layout = QVBoxLayout(self)
        layout.addWidget(self._find)
        layout.addWidget(self._table, 1)
        layout.addWidget(self._message)
        layout.addLayout(row)
        self._load()

    # -- The list ----------------------------------------------------------

    def _load(self, select: str | None = None) -> None:
        self._sources, problems = load_sources(self._path)
        self._sources.sort(key=lambda s: s.name.lower())
        self._loading = True
        self._table.setRowCount(len(self._sources))
        for row, source in enumerate(self._sources):
            self._fill_row(row, source)
        self._loading = False
        if problems:
            self._report("Ignored in your sources.yaml: " + "; ".join(problems))
        self._hide_rows()
        rows = [i for i, s in enumerate(self._sources) if s.id == select]
        if rows:
            self._table.selectRow(rows[0])
        self._update_buttons()

    def _fill_row(self, row: int, source: SourceConfig) -> None:
        health = self._health.get(source.id)
        state, details = health_of(source, health)
        success = health.last_success_at if health else None
        for column, text in enumerate(
            (
                source.name,
                COUNTRY_NAMES[source.country],
                CATEGORY_NAMES[source.category],
                state,
                relative_time(success) if success else "",
                str(health.item_count) if health and health.item_count else "",
                details,
            )
        ):
            cell = QTableWidgetItem(text)
            if column == 0:
                cell.setCheckState(
                    Qt.CheckState.Checked if source.enabled else Qt.CheckState.Unchecked
                )
                cell.setToolTip(source.url)
            elif column == 6:
                cell.setToolTip(text)
            if state == "Failing" and column == 3:
                cell.setForeground(QColor(self._theme.danger))
            elif state == "Off":
                cell.setForeground(QColor(self._theme.muted))
            self._table.setItem(row, column, cell)

    def _hide_rows(self) -> None:
        wanted = self._find.text().strip().lower()
        for row in range(self._table.rowCount()):
            cells = (self._table.item(row, c).text().lower() for c in range(len(_COLUMNS)))
            self._table.setRowHidden(row, not any(wanted in text for text in cells))

    def _selected(self) -> SourceConfig | None:
        rows = self._table.selectionModel().selectedRows()
        return self._sources[rows[0].row()] if rows else None

    def _update_buttons(self) -> None:
        source = self._selected()
        bundled = source is not None and self._editor.is_bundled(source.id)
        try:
            changed = bundled and self._editor.is_changed(source.id)
        except (ConfigError, OSError):
            changed = False
        self._edit_button.setEnabled(source is not None)
        self._test_button.setEnabled(source is not None and self._worker is None)
        self._remove_button.setEnabled(source is not None and (not bundled or changed))
        self._remove_button.setText("Undo changes" if bundled else "Remove")

    # -- Changes -----------------------------------------------------------

    def _save(self, *sources: SourceConfig) -> bool:
        try:
            self._editor.save(*sources)
        except (ConfigError, OSError) as exc:
            # A file with a mistake is never overwritten.
            self._report(f"Not saved: {exc}")
            self._load()
            return False
        self.changed = True
        self._load(sources[0].id)
        return True

    def _on_checked(self, cell: QTableWidgetItem) -> None:
        if self._loading or cell.column() != 0:
            return
        source = self._sources[cell.row()]
        enabled = cell.checkState() is Qt.CheckState.Checked
        if enabled != source.enabled:
            self._save(replace(source, enabled=enabled))

    def _add(self) -> None:
        self._open_form(None)

    def _edit(self) -> None:
        if source := self._selected():
            self._open_form(source)

    def _open_form(self, source: SourceConfig | None) -> None:
        form = SourceForm(source, self._sources, self._proxy, self)
        if form.exec() and form.result_source and self._save(form.result_source):
            self._report(f"{form.result_source.name} was saved.")

    def _remove(self) -> None:
        source = self._selected()
        if source is None:
            return
        bundled = self._editor.is_bundled(source.id)
        question = (
            f"Undo your changes to {source.name}?"
            if bundled
            else f"Remove {source.name}? Its stored items are kept."
        )
        if QMessageBox.question(self, "Sources", question) != QMessageBox.StandardButton.Yes:
            return
        try:
            self._editor.remove(source.id)
        except (ConfigError, OSError) as exc:
            self._report(f"Not saved: {exc}")
            return
        self.changed = True
        self._load(source.id)

    def _on_test(self) -> None:
        if source := self._selected():
            self._report(f"Trying {source.name}…")
            self._test(source)

    # -- OPML --------------------------------------------------------------

    def _import(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self, "Import sources", "", "OPML (*.opml *.xml);;All files (*)"
        )
        if not name:
            return
        try:
            found = parse_opml(Path(name).read_bytes(), self._sources)
        except (OpmlError, OSError) as exc:
            self._report(str(exc))
            return
        if not found:
            self._report("There is no new feed in this file.")
        elif self._save(*found):
            self._report(
                f"{len(found)} sources added. Check their country, language and category, "
                "which most files do not give."
            )

    def _export(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Export sources", "cyberwatch.opml", "OPML (*.opml)"
        )
        if not name:
            return
        try:
            Path(name).write_text(export_opml(self._sources), "utf-8")
        except OSError as exc:
            self._report(str(exc))
            return
        self._report(f"Saved to {name}. Sources that are not feeds are left out.")

    def _report(self, text: str) -> None:
        self._message.setText(text)

    def _set_busy(self, busy: bool) -> None:
        self._update_buttons()


def _combo(names: dict[str, str], current: str) -> QComboBox:
    combo = QComboBox()
    for value, name in names.items():
        combo.addItem(name, str(value))
    if combo.findData(str(current)) < 0:
        combo.addItem(str(current), str(current))
    combo.setCurrentIndex(combo.findData(str(current)))
    return combo


def _button(text: str, action: object, row: QHBoxLayout) -> QPushButton:
    button = QPushButton(text)
    button.setAutoDefault(False)
    button.clicked.connect(lambda: action())  # type: ignore[operator]
    row.addWidget(button)
    return button


__all__ = ["SourceForm", "SourcesDialog", "describe_test", "health_of"]
