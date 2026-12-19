"""The main window: filters, stories and the item being read."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from PySide6.QtCore import QByteArray, Qt, QTimer
from PySide6.QtGui import QCloseEvent, QKeySequence, QShortcut, QShowEvent
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QComboBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from cyberwatch.core import paths
from cyberwatch.core.config import load_sources
from cyberwatch.core.db import Database
from cyberwatch.core.models import SourceConfig
from cyberwatch.core.query import (
    MAX_STORIES,
    Sort,
    Story,
    delete_view,
    facets,
    find_stories,
    product_names,
    save_view,
    saved_views,
    set_read,
)
from cyberwatch.core.refresh import due_sources
from cyberwatch.core.rules import Rules
from cyberwatch.core.settings import load_settings, save_settings
from cyberwatch.core.stats import compute_stats
from cyberwatch.core.update import UpdateReport
from cyberwatch.nlp.translate import Translator
from cyberwatch.ui.dashboard import Dashboard
from cyberwatch.ui.detail_view import DetailView
from cyberwatch.ui.filters_panel import FiltersPanel
from cyberwatch.ui.item_list import StoryList, StoryModel, relative_time
from cyberwatch.ui.settings_dialog import SettingsDialog
from cyberwatch.ui.sources_dialog import SourcesDialog
from cyberwatch.ui.theme import DARK, LIGHT, THEMES, apply_theme
from cyberwatch.ui.tray import Tray
from cyberwatch.ui.workers import OpenWorker, UpdateWorker

SEARCH_DELAY_MS = 250
#: Passing quickly over stories should not download each of them.
OPEN_DELAY_MS = 350
#: How often to look for changes made by the update.
WATCH_INTERVAL_MS = 3000
STOP_TIMEOUT_MS = 15_000
#: How often to see whether it is time to refresh. Also right after a sleep.
CLOCK_INTERVAL_MS = 60_000
_SORTS = {
    "Most critical": Sort.CRITICALITY,
    "Newest": Sort.NEWEST,
    "CVSS": Sort.CVSS,
    "Source": Sort.SOURCE,
    "Country": Sort.COUNTRY,
}


class MainWindow(QMainWindow):
    def __init__(
        self,
        database: Path,
        sources: Sequence[SourceConfig],
        rules: Rules,
        translator: Translator,
    ) -> None:
        super().__init__()
        self.setWindowTitle("CyberWatch")
        self._path = database
        self._db = Database(database)
        self._sources = list(sources)
        self._rules = rules
        self._translator = translator
        self._theme = THEMES.get(self._db.get_setting("ui.theme", "dark"), DARK)
        self._update: UpdateWorker | None = None
        self._cluster: str | None = None
        self._status = ""
        self._waiting_for_first = True
        self._settings = load_settings(self._db)
        self._refreshed_at: datetime | None = None
        self._tray: Tray | None = None
        self._stopped = False

        self._names = {s.id: s.name for s in sources}
        self._model = StoryModel(self._names, self)
        self._list = StoryList(self._model, self._theme)
        self._list.story_selected.connect(self._on_story)
        self._filters = FiltersPanel(sources)
        self._filters.changed.connect(self.reload)
        self._detail = DetailView(self._db, self._theme, self._names)
        self._detail.item_requested.connect(self._show_item)
        self._detail.full_requested.connect(self._translate_full)
        self._detail.star_changed.connect(self._on_star)
        self._detail.unread_requested.connect(self.mark_unread)
        self._dashboard = Dashboard(self._theme)
        self._dashboard.stories_requested.connect(self.show_stories)

        self._opener = self._start_opener()
        self._open_timer = self._timer(OPEN_DELAY_MS, self._complete_current)
        self._search_timer = self._timer(SEARCH_DELAY_MS, self.reload)
        self._watch_timer = self._timer(WATCH_INTERVAL_MS, self._on_watch)
        self._watch_timer.setSingleShot(False)
        self._clock = self._timer(CLOCK_INTERVAL_MS, self._on_clock)
        self._clock.setSingleShot(False)

        self._build()
        self._add_shortcuts()
        apply_theme(_app(), self._theme)
        self._version = self._data_version()
        self._load_facets()
        self.reload()
        self._show_status()
        self._watch_timer.start()
        self._clock.start()

    def _start_opener(self) -> OpenWorker:
        worker = OpenWorker(self._path, self._sources, self._translator, self)
        worker.opened.connect(self._detail.completed)
        worker.start()
        return worker

    def _timer(self, interval: int, action: object) -> QTimer:
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.setInterval(interval)
        timer.timeout.connect(action)
        return timer

    # -- Layout ------------------------------------------------------------

    def _build(self) -> None:
        self._splitter = QSplitter()
        list_pane = self._build_list_pane()
        for pane in (self._filters, list_pane, self._detail):
            self._splitter.addWidget(pane)
        self._splitter.setCollapsible(1, False)
        self._splitter.setSizes([230, 560, 650])
        self._splitter.setStretchFactor(2, 1)
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self._pages = QStackedWidget()
        self._pages.addWidget(self._splitter)
        self._pages.addWidget(self._dashboard)
        layout.addWidget(self._build_top_bar())
        layout.addWidget(self._pages, 1)
        self.setCentralWidget(central)
        self.resize(1440, 860)
        if state := self._db.get_setting("ui.geometry"):
            self.restoreGeometry(QByteArray.fromBase64(state.encode()))
        if state := self._db.get_setting("ui.splitter"):
            self._splitter.restoreState(QByteArray.fromBase64(state.encode()))

    def _build_top_bar(self) -> QWidget:
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search titles, articles and CVEs  ( / )")
        self._search.setToolTip(
            "Every word must appear. Also:\n"
            '"palo alto"   an exact phrase\n'
            "cisco OR juniper   either one\n"
            "ransomware -hospital   without a word, or NOT hospital\n"
            "(cisco OR juniper) NOT ios   groups"
        )
        self._search.setAccessibleName("Search")
        self._search.setClearButtonEnabled(True)
        self._search.setMaximumWidth(460)
        self._search.textChanged.connect(self._on_search)
        self._search.returnPressed.connect(self._list.setFocus)
        self._message = QLabel()
        self._progress = QProgressBar()
        self._progress.setTextVisible(False)
        self._progress.setFixedWidth(130)
        self._progress.hide()
        self._refresh = QPushButton("Refresh")
        self._refresh.setToolTip("Fetch every source (R)")
        self._refresh.clicked.connect(lambda: self.refresh())
        theme = QPushButton("Theme")
        theme.setToolTip("Switch between dark and light")
        theme.clicked.connect(lambda: self.toggle_theme())
        sources = QPushButton("Sources")
        sources.setToolTip("Add, edit, test and switch off sources")
        sources.clicked.connect(lambda: self.open_sources())
        settings = QPushButton("Settings")
        settings.clicked.connect(lambda: self.open_settings())
        self._tabs = QButtonGroup(self)
        tabs = QHBoxLayout()
        tabs.setSpacing(4)
        for number, (name, key) in enumerate((("Stories", "1"), ("Dashboard", "2"))):
            tab = QPushButton(name)
            tab.setCheckable(True)
            tab.setToolTip(f"Ctrl+{key}")
            self._tabs.addButton(tab, number)
            tabs.addWidget(tab)
        self._tabs.button(0).setChecked(True)
        self._tabs.idClicked.connect(self.show_page)

        bar = QWidget()
        bar.setObjectName("top-bar")
        bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(10)
        layout.addLayout(tabs)
        layout.addWidget(self._search, 2)
        layout.addStretch(1)
        for widget in (self._message, self._progress, self._refresh, sources, settings, theme):
            layout.addWidget(widget)
        return bar

    def _build_list_pane(self) -> QWidget:
        self._count = QLabel()
        self._sort = QComboBox()
        self._sort.setAccessibleName("Sort by")
        for label, sort in _SORTS.items():
            self._sort.addItem(label, str(sort))
        saved = self._sort.findData(self._db.get_setting("ui.sort", str(Sort.CRITICALITY)))
        self._sort.setCurrentIndex(max(0, saved))
        self._sort.currentIndexChanged.connect(lambda: self.reload())
        self._nothing = QLabel()
        self._nothing.setObjectName("muted")
        self._nothing.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._nothing.setWordWrap(True)

        header = QHBoxLayout()
        header.setContentsMargins(12, 8, 12, 2)
        header.addWidget(self._count)
        header.addStretch()
        header.addWidget(QLabel("Sort by"))
        header.addWidget(self._sort)
        pane = QWidget()
        pane.setObjectName("list-pane")
        pane.setMinimumWidth(340)
        layout = QVBoxLayout(pane)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(header)
        layout.addWidget(self._nothing, 1)
        layout.addWidget(self._list, 1)
        return pane

    def _add_shortcuts(self) -> None:
        for key, action in (
            ("J", lambda: self._list.step(1)),
            ("K", lambda: self._list.step(-1)),
            ("O", self._detail.open_in_browser),
            ("S", self._detail.toggle_star),
            ("U", self.mark_unread),
        ):  # Meaningless while the stories are out of sight.
            QShortcut(QKeySequence(key), self._splitter).activated.connect(action)
        for key, action in (
            ("R", self.refresh),
            ("/", self._focus_search),
            ("Ctrl+F", self._focus_search),
            ("Ctrl+1", lambda: self.show_page(0)),
            ("Ctrl+2", lambda: self.show_page(1)),
            ("Ctrl+Q", self.quit),
        ):
            QShortcut(QKeySequence(key), self).activated.connect(action)
        self._views = QMenu(self)
        self._views.aboutToShow.connect(self._fill_views)
        self._filters.views.setMenu(self._views)

    def show_page(self, number: int) -> None:
        """0 for the stories, 1 for the dashboard."""
        self._tabs.button(number).setChecked(True)
        self._pages.setCurrentIndex(number)
        if number == 1:
            self._dashboard.show_stats(compute_stats(self._db))
        else:
            self._list.setFocus()

    def show_stories(self, state: dict[str, Any], text: str = "") -> None:
        """Show the stories with these filters and this search, and no others."""
        self._search.setText(text)
        self._search_timer.stop()
        self._filters.restore(state)
        self.show_page(0)

    def _on_search(self) -> None:
        self._search_timer.start()
        if self._search.hasFocus() and self._pages.currentIndex():
            self._tabs.button(0).setChecked(True)
            self._pages.setCurrentIndex(0)

    def _focus_search(self) -> None:
        self._search.setFocus()
        self._search.selectAll()

    def toggle_theme(self) -> None:
        self._theme = LIGHT if self._theme is DARK else DARK
        self._db.set_setting("ui.theme", self._theme.name)
        self._list.delegate.theme = self._theme
        apply_theme(_app(), self._theme)
        self._detail.set_theme(self._theme)
        self._dashboard.set_theme(self._theme)

    # -- Saved views -------------------------------------------------------

    def _fill_views(self) -> None:
        self._views.clear()
        views = saved_views(self._db)
        for name, view in views.items():
            self._views.addAction(
                name.replace("&", "&&"),
                lambda v=view: self.show_stories(v["filters"], v["text"]),
            )
        self._views.addSeparator()
        save = self._views.addAction("Save the current filters…", self._save_view)
        save.setEnabled(bool(self._filters.state() or self._search.text().strip()))
        if views:
            delete = self._views.addMenu("Delete")
            for name in views:
                delete.addAction(
                    name.replace("&", "&&"), lambda n=name: delete_view(self._db, n)
                )

    def _save_view(self) -> None:
        name, accepted = QInputDialog.getText(
            self, "Save view", "Name. An existing view with the same name is replaced."
        )
        if accepted and name.strip():
            view = {"filters": self._filters.state(), "text": self._search.text().strip()}
            save_view(self._db, name.strip(), view)

    # -- Other windows -----------------------------------------------------

    def open_settings(self) -> None:
        dialog = SettingsDialog(self._db, has_tray=self._tray is not None, parent=self)
        if not dialog.exec():
            return
        paused = self._settings.refresh_paused
        self._settings = dialog.settings
        self._settings.refresh_paused = paused
        if dialog.proxy_changed:
            self._restart_opener()
        if dialog.watchlist_changed:
            self._update_from([])  # Only computes the scores again.

    def open_sources(self) -> None:
        dialog = SourcesDialog(self._db, paths.user_sources_path(), self._theme, self)
        dialog.exec()
        if not dialog.changed:
            return
        self._sources, _ = load_sources(paths.user_sources_path())
        self._names.clear()
        self._names.update({s.id: s.name for s in self._sources})
        self._filters.set_sources(self._sources)
        self._restart_opener()
        self.reload()
        # New sources have never been tried, so they are due.
        self._update_from(due_sources(self._sources, self._db.load_health(), datetime.now(UTC)))

    def _restart_opener(self) -> None:
        old, self._opener = self._opener, self._start_opener()
        old.stop()
        old.finished.connect(old.deleteLater)

    # -- Tray --------------------------------------------------------------

    def use_tray(self, tray: Tray) -> None:
        self._tray = tray
        tray.toggle_requested.connect(self.toggle)
        tray.refresh_requested.connect(self.refresh)
        tray.pause_toggled.connect(self._on_pause)
        tray.critical_requested.connect(self._show_critical)
        tray.settings_requested.connect(self.open_settings)
        tray.quit_requested.connect(self.quit)
        tray.set_status(self._message.text())

    @property
    def refresh_paused(self) -> bool:
        return self._settings.refresh_paused

    def toggle(self) -> None:
        if self.isVisible() and not self.isMinimized():
            self.hide()
        else:
            self.bring_up()

    def bring_up(self) -> None:
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def _show_critical(self) -> None:
        self.bring_up()
        self.show_stories({"levels": ["critical"]})

    def _on_pause(self, paused: bool) -> None:
        self._settings.refresh_paused = paused
        save_settings(self._db, self._settings)
        self._show_status()

    # -- Stories -----------------------------------------------------------

    def reload(self) -> None:
        """Apply the filters again."""
        wanted = self._filters.current(self._search.text())
        stories = find_stories(self._db, wanted, Sort(self._sort.currentData()))
        self._list.load(stories, self._cluster)
        more = "+" if len(stories) == MAX_STORIES else ""
        self._count.setText(f"{len(stories):,}{more} {'story' if len(stories) == 1 else 'stories'}")
        self._list.setVisible(bool(stories))
        self._nothing.setVisible(not stories)
        if self._waiting_for_first and stories:
            self._waiting_for_first = False
            self._list.setFocus()  # Not the search box, so that the keys work.
        if self._db.count_items():
            self._nothing.setText("No story matches. Try clearing the filters or the search.")
        else:
            self._nothing.setText("Nothing here yet. The first stories appear within a minute.")

    def _data_version(self) -> int:
        """Changes whenever another connection writes to the database."""
        return self._db.connection.execute("PRAGMA data_version").fetchone()[0]

    def _on_watch(self) -> None:
        self._show_status()
        if self.isVisible() and (version := self._data_version()) != self._version:
            self._version = version
            self.reload()
            self._load_facets()
            if self._pages.currentIndex():
                self._dashboard.show_stats(compute_stats(self._db))

    def _load_facets(self) -> None:
        self._filters.set_facets(facets(self._db), product_names(self._db))

    def _on_story(self, story: Story) -> None:
        self._cluster = story.cluster_id
        self._show_item(story.id)
        if not story.is_read:
            set_read(self._db, story.cluster_id, True)
            story.is_read = True
            self._model.touch(self._list.currentIndex().row())

    def _show_item(self, item_id: str) -> None:
        self._detail.show_item(item_id, waiting=True)
        self._open_timer.start()

    def _complete_current(self) -> None:
        if item_id := self._detail.item_id:
            self._opener.request(item_id)

    def _translate_full(self, item_id: str) -> None:
        self._open_timer.stop()  # This request includes the other one.
        self._opener.request(item_id, translate_full=True)

    def _on_star(self, item_id: str, starred: bool) -> None:
        story = self._list.current_story()
        if story and story.id == item_id:
            story.is_starred = starred
            self._model.touch(self._list.currentIndex().row())

    def mark_unread(self) -> None:
        if story := self._list.current_story():
            set_read(self._db, story.cluster_id, False)
            story.is_read = False
            self._model.touch(self._list.currentIndex().row())

    # -- Updates -----------------------------------------------------------

    def refresh(self) -> None:
        """Fetch every source, unless it is already being done."""
        self._update_from([s for s in self._sources if s.enabled])

    def refresh_due(self) -> None:
        """Fetch only the sources that were not tried recently."""
        self._update_from(due_sources(self._sources, self._db.load_health(), datetime.now(UTC)))

    def _on_clock(self) -> None:
        minutes = self._settings.refresh_minutes
        if not minutes or self._settings.refresh_paused:
            return
        last = self._refreshed_at
        if last is None or datetime.now(UTC) - last >= timedelta(minutes=minutes):
            self.refresh_due()

    def _update_from(self, selected: Sequence[SourceConfig]) -> None:
        """Fetch these sources and process everything, unless an update is running."""
        if self._update or self._stopped:
            return
        if selected:
            self._refreshed_at = datetime.now(UTC)
        worker = UpdateWorker(
            self._path, self._sources, selected, self._rules, self._translator, self
        )
        worker.source_done.connect(self._on_source_done)
        worker.progress.connect(self._on_progress)
        worker.succeeded.connect(self._on_updated)
        worker.failed.connect(self._on_update_failed)
        worker.finished.connect(self._on_update_finished)
        self._update = worker
        self._refresh.setEnabled(False)
        self._on_progress("Fetching sources" if selected else "Analyzing", 0, 0)
        worker.start()

    def _on_source_done(self, done: int, total: int, errors: int) -> None:
        if done == total:
            self._on_progress("Analyzing", 0, 0)
            return
        failed = f" ({errors} failed)" if errors else ""
        self._on_progress(f"Fetching sources{failed}", done, total)

    def _on_progress(self, step: str, done: int, total: int) -> None:
        self._status = f"{step}: {done}/{total}" if total else f"{step}…"
        self._progress.setRange(0, total)
        self._progress.setValue(done)
        self._progress.show()
        self._show_status()

    def _on_updated(self, report: UpdateReport) -> None:
        problems = [f"{s.name}: {s.detail}" for s in report.steps if not s.ok]
        if report.results:
            self._db.set_setting("ui.last_update", int(datetime.now(UTC).timestamp()))
        self._db.set_setting("ui.last_problems", problems)

    def _on_update_failed(self, error: str) -> None:
        self._db.set_setting("ui.last_problems", [f"The update failed: {error}"])

    def _on_update_finished(self) -> None:
        self._update = None
        self._status = ""
        self._progress.hide()
        self._refresh.setEnabled(True)
        if not self._stopped:
            self._on_watch()

    def _problems(self) -> list[str]:
        """Sources that are failing, and what went wrong in the last update."""
        health = self._db.load_health()
        return [
            f"{s.name}: {health[s.id].last_error}"
            for s in self._sources
            if s.enabled and s.id in health and health[s.id].consecutive_failures
        ] + self._db.get_setting("ui.last_problems", [])

    def _show_status(self) -> None:
        if self._status:
            self._set_message(self._status, "")
            return
        updated = self._db.get_setting("ui.last_update")
        problems = self._problems()
        text = "Never updated"
        if updated:
            text = f"Updated {relative_time(datetime.fromtimestamp(updated, UTC))}"
        if problems:
            text += f", {len(problems)} problem{'s' if len(problems) > 1 else ''}"
        if self._settings.refresh_paused:
            text += " (paused)"
        self._set_message(text, "\n".join(problems))

    def _set_message(self, text: str, details: str) -> None:
        self._message.setText(text)
        self._message.setToolTip(details)
        if self._tray:
            self._tray.set_status(text)

    # -- Opening and closing -----------------------------------------------

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._stopped:
            self._on_watch()  # Nothing is redrawn while it is hidden.

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if self._tray and self._settings.close_to_tray and not self._stopped:
            self._detail.save_notes()
            self.hide()
            event.ignore()
            return
        self.shut_down()
        super().closeEvent(event)
        _app().quit()

    def quit(self) -> None:
        self.shut_down()
        _app().quit()

    def shut_down(self) -> None:
        """Save everything and stop the work in progress. Safe to repeat."""
        if self._stopped:
            return
        self._stopped = True
        self._detail.save_notes()
        for key, state in (
            ("ui.geometry", self.saveGeometry()),
            ("ui.splitter", self._splitter.saveState()),
        ):
            self._db.set_setting(key, state.toBase64().data().decode())
        self._db.set_setting("ui.sort", self._sort.currentData())
        self.hide()  # Stopping can take a few seconds.
        if self._tray:
            self._tray.hide()
        for timer in (self._watch_timer, self._open_timer, self._search_timer, self._clock):
            timer.stop()
        workers = [self._opener, *([self._update] if self._update else [])]
        for worker in workers:
            worker.stop()
        for worker in workers:
            worker.wait(STOP_TIMEOUT_MS)


def _app() -> QApplication:
    app = QApplication.instance()
    assert isinstance(app, QApplication)
    return app
