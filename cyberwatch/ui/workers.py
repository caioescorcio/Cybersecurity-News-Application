"""Threads that keep slow work away from the window.

Each has its own database connection and asyncio loop, and talks to the window
through signals only.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from cyberwatch.core.article import ArticleFetcher
from cyberwatch.core.db import Database
from cyberwatch.core.http import HttpError, HttpFetcher
from cyberwatch.core.models import FetchResult, FetchStatus, SourceConfig
from cyberwatch.core.reader import Reader
from cyberwatch.core.rules import Rules
from cyberwatch.core.settings import load_settings
from cyberwatch.core.update import update
from cyberwatch.nlp.translate import Translator

log = logging.getLogger(__name__)


class UpdateWorker(QThread):
    """Fetches the ``selected`` sources once, and processes everything stored."""

    source_done = Signal(int, int, int)  # done, total, errors
    progress = Signal(str, int, int)  # step, done, total
    succeeded = Signal(object)  # UpdateReport
    failed = Signal(str)

    def __init__(
        self,
        database: Path,
        sources: Sequence[SourceConfig],
        selected: Sequence[SourceConfig],
        rules: Rules,
        translator: Translator,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._database = database
        self._sources = list(sources)
        self._selected = list(selected)
        self._rules = rules
        self._translator = translator
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[None] | None = None
        self._stopping = False

    def run(self) -> None:
        try:
            asyncio.run(self._update())
        except asyncio.CancelledError:
            log.info("Update stopped")
        except Exception as exc:
            log.exception("Update failed")
            self.failed.emit(f"{type(exc).__name__}: {exc}")

    def stop(self) -> None:
        """Ask the update to end. What is done so far is already stored."""
        self._stopping = True
        if self._loop and self._task and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._task.cancel)

    async def _update(self) -> None:
        self._task = asyncio.current_task()
        self._loop = asyncio.get_running_loop()
        if self._stopping:
            return
        selected = self._selected
        done = errors = 0

        def count(result: FetchResult) -> None:
            nonlocal done, errors
            done += 1
            errors += result.status is FetchStatus.ERROR
            self.source_done.emit(done, len(selected), errors)

        with Database(self._database) as db:
            report = await update(
                db,
                self._sources,
                selected,
                self._rules,
                translator=self._translator,
                on_source=count,
                on_progress=self.progress.emit,
            )
        self.succeeded.emit(report)


class TaskWorker(QThread):
    """Runs one coroutine that needs the network, such as testing a source."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        action: Callable[[HttpFetcher], Awaitable[object]],
        proxy: str,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._action = action
        self._proxy = proxy

    def run(self) -> None:
        async def act() -> object:
            async with HttpFetcher(proxy=self._proxy) as http:
                return await self._action(http)

        try:
            self.succeeded.emit(asyncio.run(act()))
        except HttpError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            log.exception("Task failed")
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class OpenWorker(QThread):
    """Completes the item being read. A new request replaces the previous one."""

    opened = Signal(str, list)  # item id, problems

    def __init__(
        self,
        database: Path,
        sources: Sequence[SourceConfig],
        translator: Translator,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._database = database
        self._sources = list(sources)
        self._translator = translator
        self._loop = asyncio.new_event_loop()
        self._requests: asyncio.Queue[tuple[str, bool] | None] = asyncio.Queue()

    def run(self) -> None:
        with asyncio.Runner(loop_factory=lambda: self._loop) as runner:
            runner.run(self._serve())

    def request(self, item_id: str, *, translate_full: bool = False) -> None:
        self._submit((item_id, translate_full))

    def stop(self) -> None:
        self._submit(None)

    def _submit(self, request: tuple[str, bool] | None) -> None:
        if not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._requests.put_nowait, request)

    async def _serve(self) -> None:
        task: asyncio.Task[None] | None = None
        with Database(self._database) as db:
            async with HttpFetcher(proxy=load_settings(db).proxy) as http:
                articles = ArticleFetcher(http)
                while request := await self._requests.get():
                    if task:
                        task.cancel()
                    task = asyncio.create_task(self._open(db, articles, *request))
                if task:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

    async def _open(
        self, db: Database, articles: ArticleFetcher, item_id: str, translate_full: bool
    ) -> None:
        try:
            reader = Reader(db, self._sources, articles=articles, translator=self._translator)
            opened = await reader.open(item_id, translate_full=translate_full)
            problems = opened.problems
        except Exception as exc:
            log.exception("Could not complete item %s", item_id)
            problems = [f"This item could not be completed: {exc}"]
        self.opened.emit(item_id, problems)
