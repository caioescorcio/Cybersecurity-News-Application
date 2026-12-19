"""Completes CVEs with data from NVD, EPSS, CISA KEV and the exploit indexes."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode, urlsplit

from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.http import HttpError, HttpFetcher, Response
from cyberwatch.core.models import ExploitRef
from cyberwatch.sources import cisa_kev, epss, exploits, nvd
from cyberwatch.sources.base import SourceError

log = logging.getLogger(__name__)

NVD_HOST = urlsplit(nvd.API_URL).netloc
#: NVD allows 5 requests every 30 seconds, or 50 with an API key.
NVD_INTERVAL = 6.2
NVD_INTERVAL_WITH_KEY = 0.7
NVD_TIMEOUT = 90.0

#: After a longer pause, asking again for each tracked CVE is cheaper than
#: downloading everything that changed in NVD meanwhile.
MAX_NVD_WINDOW = timedelta(days=5)
#: On the very first run, this window already covers the CVEs of NVD's own feed.
FIRST_NVD_WINDOW = timedelta(days=2)

KEV_INTERVAL = timedelta(hours=1)
NVD_SYNC_INTERVAL = timedelta(hours=2)
EXPLOITS_INTERVAL = timedelta(hours=24)
EPSS_MAX_AGE = timedelta(hours=24)  # The model is run once a day.
UNKNOWN_CVE_RETRY = timedelta(hours=12)
GITHUB_POC_YEARS = 3

#: Called with a step name, the units done and the total.
Progress = Callable[[str, int, int], None]


@dataclass(frozen=True, slots=True)
class StepReport:
    """Outcome of one enrichment step."""

    name: str
    detail: str
    ok: bool = True


def nvd_min_interval(api_key: str | None) -> dict[str, float]:
    """Pacing to give to :class:`HttpFetcher`."""
    return {NVD_HOST: NVD_INTERVAL_WITH_KEY if api_key else NVD_INTERVAL}


class Enricher:
    """Brings the CVE tables up to date. Each step fails on its own."""

    def __init__(
        self,
        store: CveStore,
        http: HttpFetcher,
        *,
        nvd_api_key: str | None = None,
        github_token: str | None = None,
        on_progress: Progress | None = None,
        now: datetime | None = None,
    ) -> None:
        self._store = store
        self._http = http
        self._nvd_headers = {"apiKey": nvd_api_key} if nvd_api_key else {}
        self._github_headers = (
            {"Authorization": f"Bearer {github_token}"} if github_token else {}
        )
        self._progress = on_progress or (lambda *_: None)
        self._now = now or datetime.now(UTC)

    async def run(self) -> list[StepReport]:
        """Run every step that is due."""
        years = range(self._now.year, self._now.year - GITHUB_POC_YEARS, -1)
        indexes = await asyncio.gather(
            self._guard("CISA KEV", self._sync_kev()),
            self._guard(
                "Exploit-DB",
                self._sync_exploits(
                    "exploitdb", exploits.EXPLOITDB_URL, exploits.parse_exploitdb
                ),
            ),
            self._guard(
                "Metasploit",
                self._sync_exploits(
                    "metasploit", exploits.METASPLOIT_URL, exploits.parse_metasploit
                ),
            ),
            *(
                self._guard(
                    f"GitHub PoC {year}",
                    self._sync_exploits(
                        f"github:{year}",
                        exploits.GITHUB_POC_URL.format(year=year),
                        exploits.parse_github_poc,
                    ),
                )
                for year in years
            ),
        )
        # Can reveal CVEs for the next steps to look up.
        self._store.link_exploitdb_items()
        lookups = await asyncio.gather(
            self._guard("NVD changes", self._sync_nvd_changes()),
            self._guard("EPSS", self._sync_epss()),
        )
        missing = await self._guard("NVD lookups", self._look_up_in_nvd())
        return [*indexes, *lookups, missing]

    async def _guard(self, name: str, step: Awaitable[str]) -> StepReport:
        try:
            return StepReport(name, await step)
        except (HttpError, SourceError) as exc:
            log.warning("Enrichment step %s failed: %s", name, exc)
            return StepReport(name, str(exc), ok=False)
        except Exception as exc:  # One broken feed must not stop the others.
            log.exception("Enrichment step %s failed unexpectedly", name)
            return StepReport(name, f"internal error: {type(exc).__name__}: {exc}", ok=False)

    # -- Whole indexes -----------------------------------------------------

    async def _sync_index[T](
        self,
        name: str,
        url: str,
        interval: timedelta,
        parse: Callable[[bytes], Sequence[T]],
        save: Callable[[Sequence[T]], None],
    ) -> str:
        """Download an index if it is due and has changed, and store it."""
        synced_at, etag = self._store.sync_state(name)
        if synced_at and self._now - synced_at < interval:
            return "up to date"
        headers = {"If-None-Match": etag} if etag else {}
        if urlsplit(url).netloc == "api.github.com":  # The key is for nobody else.
            headers |= self._github_headers
        response = await self._http.get(url, timeout=60, headers=headers)
        if response.status == 304:
            self._store.set_sync_state(name, self._now, etag)
            return "unchanged"
        entries = await asyncio.to_thread(parse, response.content)
        if not entries:
            raise SourceError("the index came back empty, keeping the previous one")
        save(entries)
        self._store.set_sync_state(name, self._now, response.headers.get("ETag"))
        return f"{len(entries)} entries"

    async def _sync_kev(self) -> str:
        return await self._sync_index(
            "kev",
            cisa_kev.CATALOG_URL,
            KEV_INTERVAL,
            cisa_kev.parse_kev,
            self._store.replace_kev,
        )

    async def _sync_exploits(
        self, origin: str, url: str, parse: Callable[[bytes], list[ExploitRef]]
    ) -> str:
        return await self._sync_index(
            origin,
            url,
            EXPLOITS_INTERVAL,
            parse,
            lambda refs: self._store.replace_exploits(origin, refs),
        )

    # -- Individual CVEs ---------------------------------------------------

    async def _sync_nvd_changes(self) -> str:
        """Apply what changed in NVD since the last time to the tracked CVEs."""
        synced_at, _ = self._store.sync_state("nvd")
        if synced_at and self._now - synced_at < NVD_SYNC_INTERVAL:
            return "up to date"
        if synced_at and self._now - synced_at > MAX_NVD_WINDOW:
            self._store.forget_nvd_checks()
            self._store.set_sync_state("nvd", self._now)
            return "last sync was too long ago, every CVE will be looked up again"

        # A small overlap, as NVD's clock and ours may differ.
        since = (synced_at or self._now - FIRST_NVD_WINDOW) - timedelta(minutes=10)
        tracked = self._store.tracked()
        start = updated = 0
        while True:
            response = await self._get_nvd(
                lastModStartDate=since.strftime("%Y-%m-%dT%H:%M:%SZ"),
                lastModEndDate=self._now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                resultsPerPage=nvd.MAX_RESULTS_PER_PAGE,
                startIndex=start,
            )
            records, total = await asyncio.to_thread(nvd.parse_nvd, response.content)
            relevant = [r for r in records if r.id in tracked]
            self._store.save_nvd(relevant, [], self._now)
            updated += len(relevant)
            start += len(records)
            self._progress("NVD changes", min(start, total), total)
            if not records or start >= total:
                break
        self._store.set_sync_state("nvd", self._now)
        return f"{updated} tracked CVEs updated, out of {total} changes"

    async def _look_up_in_nvd(self) -> str:
        pending = self._store.missing_from_nvd(self._now, UNKNOWN_CVE_RETRY)
        found = 0
        for start in range(0, len(pending), nvd.MAX_IDS_PER_REQUEST):
            batch = pending[start : start + nvd.MAX_IDS_PER_REQUEST]
            response = await self._get_nvd(cveIds=",".join(batch))
            records, _ = await asyncio.to_thread(nvd.parse_nvd, response.content)
            # Saved one batch at a time, so that an interrupted run is not wasted.
            self._store.save_nvd(records, batch, self._now)
            found += len(records)
            self._progress("NVD lookups", start + len(batch), len(pending))
        return f"{found} of {len(pending)} found" if pending else "up to date"

    async def _get_nvd(self, **params: str | int) -> Response:
        url = f"{nvd.API_URL}?{urlencode(params, safe=',:')}"
        return await self._http.get(url, timeout=NVD_TIMEOUT, headers=self._nvd_headers)

    async def _sync_epss(self) -> str:
        pending = self._store.missing_epss(self._now, EPSS_MAX_AGE)
        found = 0
        for start in range(0, len(pending), epss.MAX_IDS_PER_REQUEST):
            batch = pending[start : start + epss.MAX_IDS_PER_REQUEST]
            query = urlencode({"cve": ",".join(batch), "limit": len(batch)}, safe=",")
            response = await self._http.get(f"{epss.API_URL}?{query}", timeout=30)
            scores = epss.parse_epss(response.content)
            self._store.save_epss(scores, batch, self._now)
            found += len(scores)
            self._progress("EPSS", start + len(batch), len(pending))
        return f"{found} of {len(pending)} found" if pending else "up to date"
