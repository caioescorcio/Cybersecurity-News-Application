"""Finds the stories to show, given what the user is looking for."""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.db import Database, to_epoch
from cyberwatch.core.scoring import CveFacts
from cyberwatch.core.search import search_condition

MAX_STORIES = 1000


class Sort(StrEnum):
    CRITICALITY = "criticality"
    NEWEST = "newest"
    SOURCE = "source"
    COUNTRY = "country"
    CVSS = "cvss"


_CVSS = "COALESCE(MAX(cvss3_score, cvss4_score), cvss3_score, cvss4_score)"
_ORDER = {
    Sort.CRITICALITY: "score DESC, sort_date DESC",
    Sort.NEWEST: "sort_date DESC, score DESC",
    Sort.SOURCE: "source_id, sort_date DESC",
    Sort.COUNTRY: "country, score DESC, sort_date DESC",
    Sort.CVSS: f"""(SELECT MAX({_CVSS}) FROM item_cves JOIN cves ON cves.id = cve_id
                    WHERE item_id = best.id AND is_primary) DESC, sort_date DESC""",
}
_ABOUT_CVE = """EXISTS (SELECT 1 FROM item_cves LEFT JOIN cves ON cves.id = cve_id
                        WHERE item_id = items.id AND is_primary AND ({}))"""
_IN_KEV = _ABOUT_CVE.format("kev_added IS NOT NULL")
#: GitHub repositories do not count: nobody has verified them.
_HAS_EXPLOIT = _ABOUT_CVE.format(
    "has_exploit_ref OR cve_id IN (SELECT cve_id FROM exploits "
    "WHERE origin IN ('metasploit', 'exploitdb'))"
)
_ON_WATCHLIST = "score_details LIKE '%\"name\": \"Watchlist\"%'"
_PRODUCT = """id IN (
    SELECT item_id FROM item_entities WHERE kind = 'vendor' AND value LIKE ?1 ESCAPE '\\'
    UNION
    SELECT item_id FROM item_cves JOIN cves ON cves.id = cve_id, json_each(products) AS pair
    WHERE is_primary AND replace(json_extract(pair.value, '$[0]') || ' '
        || json_extract(pair.value, '$[1]'), '_', ' ') LIKE ?1 ESCAPE '\\')""".replace("?1", "?")

#: Kinds of entities that can be filtered by.
ENTITY_KINDS = ("target-country", "weakness", "platform", "sector", "actor", "malware")


@dataclass(frozen=True, slots=True, kw_only=True)
class ItemFilter:
    """Conditions that an item must meet. Empty sets accept everything."""

    text: str = ""
    levels: frozenset[str] = frozenset()
    item_types: frozenset[str] = frozenset()
    countries: frozenset[str] = frozenset()
    sources: frozenset[str] = frozenset()
    #: Sources of the wanted categories. None accepts every category.
    category_sources: frozenset[str] | None = None
    languages: frozenset[str] = frozenset()
    #: (kind, value) pairs: any value of a kind will do, but every kind must match.
    entities: frozenset[tuple[str, str]] = frozenset()
    #: Part of the name of a vendor or product.
    product: str = ""
    min_score: float = 0
    since: datetime | None = None
    until: datetime | None = None
    #: Whether the dates are those of the fetch, rather than of the publication.
    by_fetch_date: bool = False
    #: Both ends included. CVEs without a value never match.
    cvss: tuple[float, float] | None = None
    epss: tuple[float, float] | None = None
    kev_only: bool = False
    exploit_only: bool = False
    patch_only: bool = False
    unread_only: bool = False
    starred_only: bool = False
    notes_only: bool = False
    translated_only: bool = False
    watchlist_only: bool = False

    def conditions(self) -> tuple[str, list[Any]]:
        """As SQL, with its parameters."""
        clauses, parameters = ["score IS NOT NULL"], []
        for column, values in (
            ("level", self.levels),
            ("item_type", self.item_types),
            ("country", self.countries),
            ("source_id", self.sources),
            ("language", self.languages),
        ):
            if values:
                clauses.append(_any_of(column, values))
                parameters += sorted(values)
        if self.category_sources is not None:
            clauses.append(_any_of("source_id", self.category_sources))
            parameters += sorted(self.category_sources)
        for kind in sorted({kind for kind, _ in self.entities}):
            values = sorted(v for k, v in self.entities if k == kind)
            clauses.append(
                "id IN (SELECT item_id FROM item_entities WHERE kind = ? AND "
                f"{_any_of('value', values)})"
            )
            parameters += [kind, *values]
        if product := self.product.strip():
            for character in "\\%_":
                product = product.replace(character, "\\" + character)
            clauses.append(_PRODUCT)
            parameters += [f"%{product}%"] * 2
        if condition := search_condition(self.text):
            clauses.append(condition[0])
            parameters += condition[1]
        if self.min_score:
            clauses.append("score >= ?")
            parameters.append(self.min_score)
        date = "fetched_at" if self.by_fetch_date else "sort_date"
        for moment, operator in ((self.since, ">="), (self.until, "<")):
            if moment:
                clauses.append(f"{date} {operator} ?")
                parameters.append(to_epoch(moment))
        for limits, value in ((self.cvss, _CVSS), (self.epss, "epss")):
            if limits:
                clauses.append(_ABOUT_CVE.format(f"{value} BETWEEN ? AND ?"))
                parameters += limits
        for wanted, clause in (
            (self.kev_only, _IN_KEV),
            (self.exploit_only, _HAS_EXPLOIT),
            (self.patch_only, _ABOUT_CVE.format("has_patch")),
            (self.unread_only, "NOT is_read"),
            (self.starred_only, "is_starred"),
            (self.notes_only, "notes <> ''"),
            (self.translated_only, "title_en IS NOT NULL"),
            (self.watchlist_only, _ON_WATCHLIST),
        ):
            if wanted:
                clauses.append(clause)
        return " AND ".join(clauses), parameters


def _any_of(column: str, values: Collection[str]) -> str:
    return f"{column} IN ({','.join('?' * len(values))})"


@dataclass(slots=True, kw_only=True)
class Story:
    """The best matching item of a group about the same thing."""

    id: str
    cluster_id: str
    source_id: str
    url: str
    title: str
    original_title: str
    language: str
    country: str
    item_type: str
    level: str
    score: float
    date: datetime
    is_read: bool
    is_starred: bool
    translated: bool
    score_details: str
    #: How many more items tell the same story, whether or not they match.
    others: int
    cves: list[CveFacts]


def find_stories(
    db: Database, wanted: ItemFilter, sort: Sort = Sort.CRITICALITY, limit: int = MAX_STORIES
) -> list[Story]:
    """One story for each group with any matching item."""
    where, parameters = wanted.conditions()
    rows = db.connection.execute(
        f"""
        SELECT *, (SELECT COUNT(*) - 1 FROM items WHERE cluster_id = best.cluster_id) AS others
        FROM (
            SELECT id, cluster_id, source_id, url, title, title_en, language, country,
                   item_type, level, score, score_details, sort_date, is_read, is_starred,
                   ROW_NUMBER() OVER (PARTITION BY cluster_id
                                      ORDER BY score DESC, sort_date DESC) AS place
            FROM items WHERE {where}
        ) AS best
        WHERE place = 1 ORDER BY {_ORDER[sort]} LIMIT ?
        """,
        (*parameters, limit),
    ).fetchall()
    facts = CveStore(db).facts()
    primary: defaultdict[str, list[str]] = defaultdict(list)
    for item_id, cve_id in db.connection.execute(
        "SELECT item_id, cve_id FROM item_cves WHERE is_primary"
    ):
        primary[item_id].append(cve_id)
    return [_story(row, primary.get(row["id"], []), facts) for row in rows]


def _story(row: sqlite3.Row, cve_ids: list[str], facts: dict[str, CveFacts]) -> Story:
    cves = [facts.get(c) or CveFacts(id=c) for c in cve_ids]
    return Story(
        id=row["id"],
        cluster_id=row["cluster_id"],
        source_id=row["source_id"],
        url=row["url"],
        title=row["title_en"] or row["title"],
        original_title=row["title"],
        language=row["language"],
        country=row["country"],
        item_type=row["item_type"],
        level=row["level"],
        score=row["score"],
        date=datetime.fromtimestamp(row["sort_date"], UTC),
        is_read=bool(row["is_read"]),
        is_starred=bool(row["is_starred"]),
        translated=row["title_en"] is not None,
        score_details=row["score_details"],
        others=row["others"],
        cves=sorted(cves, key=lambda c: -(c.cvss or 0)),
    )


def related_items(db: Database, item_id: str, limit: int = 30) -> list[sqlite3.Row]:
    """Other items of the same story, or about the same CVEs."""
    return db.connection.execute(
        """
        SELECT id, source_id, url, title, title_en, sort_date, is_read FROM items
        WHERE id <> :id AND (
            cluster_id = (SELECT cluster_id FROM items WHERE id = :id)
            OR id IN (SELECT item_id FROM item_cves WHERE is_primary AND cve_id IN
                      (SELECT cve_id FROM item_cves WHERE item_id = :id AND is_primary)))
        ORDER BY sort_date DESC LIMIT :limit
        """,
        {"id": item_id, "limit": limit},
    ).fetchall()


def facets(db: Database) -> dict[str, list[str]]:
    """The entities found so far, by kind, the most frequent first."""
    found: dict[str, list[str]] = {kind: [] for kind in ENTITY_KINDS}
    for kind, value in db.connection.execute(
        f"""
        SELECT kind, value FROM item_entities WHERE {_any_of("kind", ENTITY_KINDS)}
        GROUP BY kind, value ORDER BY COUNT(*) DESC, value
        """,
        ENTITY_KINDS,
    ):
        found[kind].append(value)
    return found


def product_names(db: Database) -> list[str]:
    """Vendors, and products with their vendor, for autocompletion."""
    rows = db.connection.execute(
        """
        SELECT value FROM item_entities WHERE kind = 'vendor'
        UNION
        SELECT replace(json_extract(pair.value, '$[0]') || ' '
                       || json_extract(pair.value, '$[1]'), '_', ' ')
        FROM item_cves JOIN cves ON cves.id = cve_id, json_each(products) AS pair
        WHERE is_primary
        """
    )
    return sorted((row[0] for row in rows), key=str.casefold)


# -- Saved views -----------------------------------------------------------


def saved_views(db: Database) -> dict[str, dict[str, Any]]:
    """The filters of each view, by name."""
    rows = db.connection.execute("SELECT name, filters FROM saved_views ORDER BY name")
    return {row["name"]: json.loads(row["filters"]) for row in rows}


def save_view(db: Database, name: str, filters: dict[str, Any]) -> None:
    db.connection.execute(
        "INSERT OR REPLACE INTO saved_views (name, filters, created_at) VALUES (?, ?, ?)",
        (name, json.dumps(filters, ensure_ascii=False), to_epoch(datetime.now(UTC))),
    )


def delete_view(db: Database, name: str) -> None:
    db.connection.execute("DELETE FROM saved_views WHERE name = ?", (name,))


# -- Marks made by the user ------------------------------------------------


def set_read(db: Database, cluster_id: str, read: bool) -> None:
    """Mark every item of a story."""
    db.connection.execute(
        "UPDATE items SET is_read = ? WHERE cluster_id = ?", (read, cluster_id)
    )


def set_starred(db: Database, item_id: str, starred: bool) -> None:
    db.connection.execute("UPDATE items SET is_starred = ? WHERE id = ?", (starred, item_id))


def set_notes(db: Database, item_id: str, notes: str) -> None:
    db.connection.execute("UPDATE items SET notes = ? WHERE id = ?", (notes, item_id))
