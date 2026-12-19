"""Base class of every source plugin."""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta

from cyberwatch.core.http import HttpError, HttpFetcher
from cyberwatch.core.models import (
    CacheValidators,
    FetchResult,
    FetchStatus,
    RawItem,
    SourceConfig,
)
from cyberwatch.core.normalize import raw_item_id

#: How much of a summary ``include_pattern`` looks at. Some feeds put the whole
#: article there, where a passing mention says nothing about its subject.
LEAD_CHARS = 300

_OLDEST = datetime.min.replace(tzinfo=UTC)
_PLACEHOLDER = re.compile(r"\{(year|utc_now|utc_minus_(\d+)d)\}")


class SourceError(Exception):
    """The source answered, but not with something we can read."""


def expand_url(template: str, now: datetime) -> str:
    """Fill ``{year}``, ``{utc_now}`` and ``{utc_minus_Nd}`` in a source URL."""

    def replace(match: re.Match[str]) -> str:
        if match[1] == "year":
            return str(now.year)
        moment = now - timedelta(days=int(match[2] or 0))
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    return _PLACEHOLDER.sub(replace, template)


class Source(ABC):
    """Downloads a document and parses it into raw items.

    Subclasses implement :meth:`parse`, a pure function of the document, which
    keeps them testable without network access.
    """

    #: Sent as the ``Accept`` header.
    accept = "*/*"

    def __init__(self, config: SourceConfig) -> None:
        self.config = config

    @abstractmethod
    def parse(self, content: bytes, url: str) -> list[RawItem]:
        """Parse a document downloaded from ``url``.

        Raises :class:`SourceError` if it is not in the expected format.
        """

    async def fetch(
        self, http: HttpFetcher, validators: CacheValidators | None = None
    ) -> FetchResult:
        """Fetch and parse the source. Expected failures are reported, not raised."""
        started_at = datetime.now(UTC)
        clock = time.perf_counter()
        result = FetchResult(
            source=self.config, status=FetchStatus.OK, started_at=started_at
        )
        try:
            await self._fetch_into(result, http, validators)
        except HttpError as exc:
            result.status = FetchStatus.ERROR
            result.http_status = exc.status
            result.error = str(exc)
        except SourceError as exc:
            result.status = FetchStatus.ERROR
            result.error = str(exc)
        result.duration_seconds = time.perf_counter() - clock
        return result

    async def _before_request(self, url: str) -> None:
        """Hook to refuse a request, by raising :class:`SourceError`."""

    async def _fetch_into(
        self, result: FetchResult, http: HttpFetcher, validators: CacheValidators | None
    ) -> None:
        try:
            await self._fetch_year(result, http, validators, result.started_at)
        except HttpError as exc:
            # In January, the page of the new year may not exist yet.
            if exc.status != 404 or "{year}" not in self.config.url:
                raise
            last_year = result.started_at.replace(month=12, day=31) - timedelta(days=366)
            await self._fetch_year(result, http, validators, last_year)

    async def _fetch_year(
        self,
        result: FetchResult,
        http: HttpFetcher,
        validators: CacheValidators | None,
        now: datetime,
    ) -> None:
        url = expand_url(self.config.url, now)
        fingerprint = hashlib.sha256(f"{url}\n{self.config!r}".encode()).hexdigest()
        headers = {"Accept": self.accept}
        if validators and validators.fingerprint == fingerprint:
            if validators.etag:
                headers["If-None-Match"] = validators.etag
            if validators.last_modified:
                headers["If-Modified-Since"] = validators.last_modified

        await self._before_request(url)
        response = await http.get(
            url, timeout=self.config.timeout_seconds, headers=headers
        )
        result.http_status = response.status
        if response.moved_to:
            result.warnings.append(f"moved permanently to {response.moved_to}")
        if response.status == 304:
            result.status = FetchStatus.NOT_MODIFIED
            return

        # Parsing is CPU-bound and can take a second on multi-megabyte feeds.
        entries = await asyncio.to_thread(self.parse, response.content, response.url)
        result.total_entries = len(entries)
        result.items = self._select(entries, result.warnings)
        if not entries:
            result.status = FetchStatus.EMPTY
        result.validators = CacheValidators(
            fingerprint=fingerprint,
            etag=response.headers.get("ETag"),
            last_modified=response.headers.get("Last-Modified"),
        )

    def _select(self, entries: list[RawItem], warnings: list[str]) -> list[RawItem]:
        """Filter, remove duplicates and keep the newest ``max_items``."""
        if self.config.include_pattern:
            wanted = re.compile(self.config.include_pattern, re.I)
            entries = [
                e
                for e in entries
                if any(wanted.search(text) for text in (e.url, e.title, e.summary[:LEAD_CHARS]))
            ]
        # Feeds are not reliably sorted: CERT-FR lists 2015 alerts first.
        # Undated entries go last, in feed order.
        entries = sorted(entries, key=lambda e: e.published_at or _OLDEST, reverse=True)
        # MSRC repeats an advisory for each revision: the newest one wins.
        unique: dict[str, RawItem] = {}
        for entry in entries:
            unique.setdefault(raw_item_id(entry, self.config), entry)
        if len(unique) < len(entries):
            warnings.append(f"{len(entries) - len(unique)} repeated entries merged")
        return list(unique.values())[: self.config.max_items]
