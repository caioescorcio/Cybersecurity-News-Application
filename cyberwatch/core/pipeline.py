"""Runs stored items through analysis, enrichment, grouping and scoring."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import asdict, replace
from datetime import UTC, datetime
from urllib.parse import urlsplit

from cyberwatch.core.analyze import Analyzer, extract_cves
from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.db import Database
from cyberwatch.core.dedup import Candidate, ClusterOptions, cluster
from cyberwatch.core.enrich import Enricher, Progress, StepReport
from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.models import Category, ItemType, SourceConfig
from cyberwatch.core.reader import Reader
from cyberwatch.core.rules import Rules
from cyberwatch.core.scoring import CveFacts, ItemFacts, Scorer
from cyberwatch.nlp.langdetect import detect_language

WATCHLIST_SETTING = "watchlist"
#: Incremented when the code of the analysis changes, to redo stored items.
ANALYSIS_VERSION = 2
ANALYSIS_BATCH = 500

#: Titles of these sources follow templates, so their likeness means nothing.
_TEMPLATED = {
    Category.GOV_CERT,
    Category.VENDOR_ADVISORY,
    Category.VULN_DB,
    Category.EXPLOIT,
}
#: Stories about something that happened, rather than about a vulnerability.
_EVENTS = {
    ItemType.RANSOMWARE,
    ItemType.INCIDENT,
    ItemType.DATA_BREACH,
    ItemType.APT,
    ItemType.MALWARE,
    ItemType.PHISHING,
    ItemType.POLICY,
    ItemType.NEWS,
}
#: An item with more vendors than this is about a component they all share.
_MAX_VENDORS = 5
#: Beyond this many, CVEs that are only mentioned say nothing about the item.
_MAX_MENTIONED = 3


class Pipeline:
    """The processing that follows each fetch."""

    def __init__(self, db: Database, rules: Rules, sources: Iterable[SourceConfig]) -> None:
        self._db = db
        self._cves = CveStore(db)
        self._rules = rules
        self._analyzer = Analyzer(rules)
        self._scorer = Scorer(rules)
        self._sources = {s.id: s for s in sources}

    async def run(
        self,
        http: HttpFetcher | None,
        *,
        reader: Reader | None = None,
        nvd_api_key: str | None = None,
        github_token: str | None = None,
        on_progress: Progress | None = None,
    ) -> list[StepReport]:
        """Process everything.

        Without ``http`` no CVE data is looked up. Without ``reader`` no article
        is read, translated or summarized.
        """
        reports: list[StepReport] = []
        self.analyze()
        # Ranked right away with what is already known: the rest can be slow.
        self.rank()
        if reader:
            reports.append(await reader.read_advisories())
            self.analyze()
        if http:
            enricher = Enricher(
                self._cves,
                http,
                nvd_api_key=nvd_api_key,
                github_token=github_token,
                on_progress=on_progress,
            )
            reports += await enricher.run()
        self.rank()
        if reader:
            # Only now is it known which stories matter most.
            reports.append(await reader.read_top_stories())
            self.analyze()
            reports.append(await reader.translate_pending())
            reports.append(await reader.summarize_top_stories())
            self.rank()  # English titles reveal more items about the same story.
        return reports

    def analyze(self) -> int:
        """Analyze new and revised items. Returns how many there were."""
        count = sum(self._analyze_source(source_id) for source_id in self._db.source_ids())
        if count:
            self._cves.link_exploitdb_items()  # Analysis has just reset these.
        return count

    def _analyze_source(self, source_id: str) -> int:
        source = self._sources.get(source_id)
        fingerprint = f"{ANALYSIS_VERSION}-{self._rules.analysis_fingerprint}"
        if source:  # The settings that influence the analysis.
            fingerprint += f"-{source.category}-{source.item_type}"
        rows = self._db.items_to_analyze(source_id, fingerprint)
        for start in range(0, len(rows), ANALYSIS_BATCH):
            analyses = {
                row["id"]: replace(
                    self._analyzer.analyze(
                        title=row["title"],
                        summary=row["raw_summary"],
                        body=row["full_text"],
                        tags=json.loads(row["tags"]),
                        url=row["url"],
                        source=source,
                    ),
                    language=detect_language(
                        row["title"],
                        row["raw_summary"],
                        source.language if source else row["language"],
                    ),
                )
                for row in rows[start : start + ANALYSIS_BATCH]
            }
            self._db.save_analyses(analyses, fingerprint)
        return len(rows)

    def rank(self, now: datetime | None = None) -> None:
        """Group and score every item."""
        now = now or datetime.now(UTC)
        self._add_cve_entities()
        rows = self._db.items_to_rank()
        primary, mentioned = self._db.cves_by_item()
        entities = self._db.entities_by_item()

        sites = {row["id"]: site_of(row["url"]) for row in rows}
        dates = {row["id"]: datetime.fromtimestamp(row["sort_date"], UTC) for row in rows}
        clusters = cluster(
            (
                Candidate(
                    id=row["id"],
                    title=row["title_en"] or row["title"],
                    language="en" if row["title_en"] else row["language"],
                    site=sites[row["id"]],
                    date=dates[row["id"]],
                    cves=frozenset(primary.get(row["id"], ())),
                    free_title=self._category(row["source_id"]) not in _TEMPLATED,
                )
                for row in rows
            ),
            ClusterOptions(**self._rules.scoring["clustering"]),
        )
        # Databases list every CVE, so being in one corroborates nothing.
        reporters: defaultdict[str, set[str]] = defaultdict(set)
        for row in rows:
            if self._category(row["source_id"]) is not Category.VULN_DB:
                reporters[clusters[row["id"]]].add(sites[row["id"]])

        known = self._cves.facts()
        watchlist = compile_watchlist(self._db.get_setting(WATCHLIST_SETTING, []))
        results = []
        for row in rows:
            item_id = row["id"]
            about = primary.get(item_id, [])
            cves = about or mentioned.get(item_id, [])
            if not about and len(cves) > _MAX_MENTIONED:
                cves = []
            own = entities.get(item_id, {})
            names = {value for values in own.values() for value in values}
            searchable = "\n".join((row["title"], row["title_en"] or "", *cves, *names))
            signals = json.loads(row["signals"])
            source = self._sources.get(row["source_id"])
            score = self._scorer.score(
                ItemFacts(
                    item_type=ItemType(row["item_type"]),
                    date=dates[item_id],
                    trust_level=source.trust_level if source else 3,
                    cves=[known.get(c) or CveFacts(id=c) for c in cves],
                    only_mentioned=not about or _is_background(row),
                    stated_cvss=signals.get("cvss"),
                    stated_level=signals.get("level"),
                    says_exploited=signals.get("exploited", False),
                    says_public_exploit=signals.get("public_exploit", False),
                    official_alert=signals.get("alert", False),
                    sectors=frozenset(own.get("sector", ())),
                    reporting_sites=len(reporters[clusters[item_id]]),
                    watchlist_matches=[t for t, p in watchlist if p.search(searchable)],
                ),
                now,
            )
            details = json.dumps([asdict(f) for f in score.factors], ensure_ascii=False)
            results.append((clusters[item_id], score.value, score.level, details, item_id))
        self._db.save_scores(results)

    def _add_cve_entities(self) -> None:
        """Tag items with the vendors and weaknesses of the CVEs they are about."""
        new: set[tuple[str, str, str]] = set()
        vendors: defaultdict[str, set[str]] = defaultdict(set)
        for item_id, products, cwes in self._cves.products_by_item():
            vendors[item_id].update(self._analyzer.vendor(vendor) for vendor, _ in products)
            new.update(
                (item_id, "weakness", name) for name in self._analyzer.weaknesses(cwes)
            )
        for item_id, names in vendors.items():
            if len(names) <= _MAX_VENDORS:
                new.update((item_id, "vendor", name) for name in names)
        with self._db.transaction():
            self._db.add_entities(new)

    def _category(self, source_id: str) -> Category:
        source = self._sources.get(source_id)
        return source.category if source else Category.NEWS


def _is_background(row: sqlite3.Row) -> bool:
    """Whether the CVEs of an item only explain how something happened.

    A story about a breach is not a warning about the old flaw behind it,
    unless the headline says so.
    """
    return row["item_type"] in _EVENTS and not extract_cves(row["title"])


def compile_watchlist(terms: Sequence[str]) -> list[tuple[str, re.Pattern[str]]]:
    """Prepare whole-word, case-insensitive searches for each term."""
    return [
        (term, re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", re.I))
        for term in terms
        if term.strip()
    ]


def site_of(url: str) -> str:
    """The site behind a URL, treating subdomains as one publisher."""
    host = urlsplit(url).hostname or ""
    labels = host.split(".")
    # "gov.uk", "com.br": such endings are a single suffix.
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3 else 2
    return ".".join(labels[-size:])
