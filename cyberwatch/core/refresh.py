"""Fetches many sources concurrently, isolating each one's failures."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta

from cyberwatch.core.db import SourceHealth
from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.models import (
    CacheValidators,
    FetchResult,
    FetchStatus,
    SourceConfig,
)
from cyberwatch.sources import SourceError, create_source

log = logging.getLogger(__name__)

MAX_CONCURRENT_SOURCES = 10


def due_sources(
    sources: Iterable[SourceConfig], health: Mapping[str, SourceHealth], now: datetime
) -> list[SourceConfig]:
    """Enabled sources that were not tried for as long as they ask for."""

    def is_due(source: SourceConfig) -> bool:
        known = health.get(source.id)
        # A little early is better than a whole refresh too late.
        wait = timedelta(minutes=source.refresh_minutes * 0.9)
        return known is None or now - known.last_attempt_at >= wait

    return [s for s in sources if s.enabled and is_due(s)]


def _failure(config: SourceConfig, started: datetime, error: str) -> FetchResult:
    return FetchResult(
        source=config, status=FetchStatus.ERROR, started_at=started, error=error
    )


async def refresh(
    sources: Iterable[SourceConfig],
    *,
    validators: Mapping[str, CacheValidators] | None = None,
    on_result: Callable[[FetchResult], None] | None = None,
    http: HttpFetcher | None = None,
) -> list[FetchResult]:
    """Fetch ``sources`` and return one result each, in input order.

    ``on_result`` is called as each source completes, for live progress.
    """
    known = validators or {}
    gate = asyncio.Semaphore(MAX_CONCURRENT_SOURCES)

    async def run(config: SourceConfig, fetcher: HttpFetcher) -> FetchResult:
        async with gate:
            started = datetime.now(UTC)
            try:
                result = await create_source(config).fetch(fetcher, known.get(config.id))
            except SourceError as exc:
                result = _failure(config, started, str(exc))
            except Exception as exc:  # A bug in one source must not stop the rest.
                log.exception("Unexpected failure in source %s", config.id)
                message = f"internal error: {type(exc).__name__}: {exc}"
                result = _failure(config, started, message)
        if result.status is FetchStatus.ERROR:
            log.warning("Source %s failed: %s", config.id, result.error)
        if on_result:
            on_result(result)
        return result

    async def run_all(fetcher: HttpFetcher) -> list[FetchResult]:
        return list(await asyncio.gather(*(run(s, fetcher) for s in sources)))

    if http is not None:
        return await run_all(http)
    async with HttpFetcher() as fetcher:
        return await run_all(fetcher)
