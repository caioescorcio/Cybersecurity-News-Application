"""Makes items readable: full articles, English translations and summaries.

Titles and summaries of every foreign item are translated in the background.
The rest is slow, so it is only done for the most important items, and for the
others when they are opened. All results are stored in the database.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from cyberwatch.core.article import ArticleError, ArticleFetcher
from cyberwatch.core.db import Database
from cyberwatch.core.enrich import Progress, StepReport
from cyberwatch.core.models import Category, SourceConfig
from cyberwatch.core.text import shorten
from cyberwatch.nlp.summarize import LexRankSummarizer, Summarizer
from cyberwatch.nlp.translate import READ_AS_IS, Translator

#: Pages of databases add nothing to what is already known about the CVE, and
#: those of exploit collections contain the exploit code, which is never stored.
_NEVER_READ = {Category.VULN_DB, Category.EXPLOIT}
_ADVISORIES = {Category.GOV_CERT, Category.VENDOR_ADVISORY}

#: A feed that gives this much text is considered to give the whole article.
COMPLETE_CHARS = 1500
ADVISORY_MAX_AGE = timedelta(days=14)
TOP_MAX_AGE = timedelta(days=7)
MAX_ADVISORIES = 150
MAX_TOP = 60
MAX_SUMMARIES = 150
#: Seconds to spend on one site in each run, given the delay that it asks for.
SITE_BUDGET = 60.0
MAX_SITES = 10
#: A page that failed is tried again when the item is opened, after this long.
RETRY_AFTER = timedelta(hours=1)
BACKGROUND_RETRY_AFTER = timedelta(days=1)
TRANSLATION_BATCH = 20


@dataclass(slots=True)
class OpenedItem:
    """An item ready to be shown, and what could not be done for it."""

    row: sqlite3.Row
    problems: list[str] = field(default_factory=list)


class Reader:
    """Fills in the texts of items. Without ``articles``, nothing is downloaded."""

    def __init__(
        self,
        db: Database,
        sources: Iterable[SourceConfig],
        *,
        articles: ArticleFetcher | None = None,
        translator: Translator | None = None,
        summarizer: Summarizer | None = None,
        on_progress: Progress | None = None,
        now: datetime | None = None,
    ) -> None:
        self._db = db
        self._sources = list(sources)
        self._articles = articles
        self._translator = translator
        self._summarizer = summarizer or LexRankSummarizer()
        self._progress = on_progress or (lambda *_: None)
        self._now = now or datetime.now(UTC)

    # -- In the background -------------------------------------------------

    async def read_advisories(self) -> StepReport:
        """Read recent advisories whose feed does not say which CVEs they are about."""
        rows = self._db.articles_to_read(
            self._readable(_ADVISORIES),
            since=self._now - ADVISORY_MAX_AGE,
            retry_before=self._now - BACKGROUND_RETRY_AFTER,
            without_cves=True,
            limit=MAX_ADVISORIES,
        )
        return await self._read_all("Advisory pages", rows)

    async def read_top_stories(self) -> StepReport:
        """Read the most important recent articles in full."""
        rows = self._db.articles_to_read(
            self._readable(set(Category)),
            since=self._now - TOP_MAX_AGE,
            retry_before=self._now - BACKGROUND_RETRY_AFTER,
            levels=("critical", "high"),
            shorter_than=COMPLETE_CHARS,
            limit=MAX_TOP,
        )
        return await self._read_all("Article pages", rows)

    async def translate_pending(self) -> StepReport:
        """Translate titles and summaries, the most important items first."""
        name = "Translation"
        translator = self._translator
        if translator is None or not translator.languages:
            return StepReport(name, "no translation model is installed")
        rows = self._db.items_to_translate(translator.languages, translator.name)
        done = 0
        for start in range(0, len(rows), TRANSLATION_BATCH):
            batch = rows[start : start + TRANSLATION_BATCH]
            for language in {row["language"] for row in batch}:
                await self._translate([r for r in batch if r["language"] == language])
            done += len(batch)
            self._progress(name, done, len(rows))
        return StepReport(name, f"{done} items translated" if rows else "up to date")

    async def summarize_top_stories(self) -> StepReport:
        name = "Summaries"
        rows = self._db.items_to_summarize(
            self._readable(set(Category), pages=False),
            since=self._now - TOP_MAX_AGE,
            limit=MAX_SUMMARIES,
        )
        for done, row in enumerate(rows, start=1):
            await self._summarize(row)
            self._progress(name, done, len(rows))
        return StepReport(name, f"{len(rows)} items summarized" if rows else "up to date")

    # -- On demand ---------------------------------------------------------

    async def open(self, item_id: str, *, translate_full: bool = False) -> OpenedItem:
        """Complete one item. Problems never prevent it from being shown."""
        row = self._db.get_item(item_id)
        opened = OpenedItem(row)
        if self._should_read(row):
            await self._read(row)
            row = self._db.get_item(item_id)
        if row["article_error"]:
            opened.problems.append(f"Full article not available: {row['article_error']}")

        foreign = row["language"] not in READ_AS_IS
        can_translate = self._can_translate(row["language"])
        if foreign and not can_translate:
            opened.problems.append(f"No translation from {row['language']!r} is installed.")
        if can_translate and self._translator:
            if row["translated_with"] != self._translator.name:
                await self._translate([row])
                row = self._db.get_item(item_id)
            if translate_full and row["full_text"] and row["full_text_en"] is None:
                [text] = await self._to_english([row["full_text"]], row["language"])
                self._db.save_full_translation(item_id, text)

        if row["digest"] is None:
            await self._summarize(row)
        opened.row = self._db.get_item(item_id)
        return opened

    # -- Steps -------------------------------------------------------------

    def _readable(self, categories: set[Category], *, pages: bool = True) -> list[str]:
        return [
            s.id
            for s in self._sources
            if s.category in categories - _NEVER_READ and (s.full_text or not pages)
        ]

    def _should_read(self, row: sqlite3.Row) -> bool:
        if self._articles is None or len(row["full_text"]) >= COMPLETE_CHARS:
            return False
        if row["source_id"] not in self._readable(set(Category)):
            return False
        checked = row["article_checked_at"]
        if checked is None:
            return True
        too_soon = self._now.timestamp() - checked < RETRY_AFTER.total_seconds()
        return bool(row["article_error"]) and not too_soon

    async def _read_all(self, name: str, rows: Sequence[sqlite3.Row]) -> StepReport:
        if self._articles is None or not rows:
            return StepReport(name, "up to date")
        by_site: defaultdict[str, list[sqlite3.Row]] = defaultdict(list)
        for row in rows:
            by_site[urlsplit(row["url"]).netloc].append(row)
        gate = asyncio.Semaphore(MAX_SITES)
        outcomes: list[bool] = []

        async def read_site(site_rows: list[sqlite3.Row], articles: ArticleFetcher) -> None:
            async with gate:
                delay = await articles.delay(site_rows[0]["url"])
                # The rest is left for the next run.
                for row in site_rows[: max(1, int(SITE_BUDGET / delay))]:
                    outcomes.append(await self._read(row))
                    self._progress(name, len(outcomes), len(rows))

        await asyncio.gather(*(read_site(r, self._articles) for r in by_site.values()))
        return StepReport(name, f"{sum(outcomes)} of {len(outcomes)} read")

    async def _read(self, row: sqlite3.Row) -> bool:
        """Fetch and store one article. Returns whether it worked."""
        assert self._articles is not None
        text = error = ""
        try:
            text = await self._articles.fetch(row["url"])
        except ArticleError as exc:
            error = str(exc)
        self._db.save_article(row["id"], text, error, self._now)
        return not error

    async def _translate(self, rows: Sequence[sqlite3.Row]) -> None:
        """Translate the title and summary of items in the same language."""
        assert self._translator is not None
        texts = [text for row in rows for text in (row["title"], row["raw_summary"])]
        english = await self._to_english(texts, rows[0]["language"])
        self._db.save_translations(
            [
                (title, summary, self._translator.name, row["id"])
                for row, title, summary in zip(rows, english[::2], english[1::2], strict=True)
            ]
        )

    async def _to_english(self, texts: Sequence[str], language: str) -> list[str]:
        assert self._translator is not None
        return await asyncio.to_thread(self._translator.translate, texts, language)

    def _can_translate(self, language: str) -> bool:
        return self._translator is not None and language in self._translator.languages

    async def _summarize(self, row: sqlite3.Row) -> None:
        language = row["language"]
        digest = await asyncio.to_thread(self._summarizer.summarize, _body(row), language)
        # Some items have no prose at all, only a list or half a sentence.
        digest = digest or shorten(row["raw_summary"], 600)
        if digest and self._can_translate(language):
            # Summarized first and then translated: much faster than the reverse.
            [digest] = await self._to_english([digest], language)
        self._db.save_summary(row["id"], digest)


def _body(row: sqlite3.Row) -> str:
    return max(row["full_text"], row["raw_summary"], key=len)
