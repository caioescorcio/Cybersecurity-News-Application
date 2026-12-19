"""SQLite storage: schema migrations, items, full-text search, source health."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from cyberwatch.core.models import (
    Analysis,
    CacheValidators,
    FetchResult,
    FetchStatus,
    Item,
    Purpose,
)
from cyberwatch.core.normalize import normalize

log = logging.getLogger(__name__)

# Timestamps are integer Unix seconds (UTC). Lists and objects are JSON text.
# Never edit a released migration: append a new one.
_MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE items (
        -- Explicit integer key: the FTS index refers to it, and VACUUM may
        -- renumber implicit rowids.
        pk            INTEGER PRIMARY KEY,
        id            TEXT    NOT NULL UNIQUE,
        source_id     TEXT    NOT NULL,
        url           TEXT    NOT NULL,
        country       TEXT    NOT NULL,
        language      TEXT    NOT NULL,
        item_type     TEXT,
        title         TEXT    NOT NULL,
        title_en      TEXT,
        raw_summary   TEXT    NOT NULL DEFAULT '',
        summary_en    TEXT,
        full_text     TEXT    NOT NULL DEFAULT '',
        full_text_en  TEXT,
        digest        TEXT,
        author        TEXT    NOT NULL DEFAULT '',
        tags          TEXT    NOT NULL DEFAULT '[]',
        cve_ids       TEXT    NOT NULL DEFAULT '',
        published_at  INTEGER,
        fetched_at    INTEGER NOT NULL,
        sort_date     INTEGER GENERATED ALWAYS AS
                      (COALESCE(published_at, fetched_at)) VIRTUAL,
        cluster_id    TEXT,
        score         REAL,
        level         TEXT,
        score_details TEXT,
        is_read       INTEGER NOT NULL DEFAULT 0,
        is_starred    INTEGER NOT NULL DEFAULT 0,
        notes         TEXT    NOT NULL DEFAULT ''
    );
    CREATE INDEX items_by_date    ON items (sort_date DESC);
    CREATE INDEX items_by_score   ON items (score DESC, sort_date DESC);
    CREATE INDEX items_by_source  ON items (source_id);
    CREATE INDEX items_by_cluster ON items (cluster_id);

    CREATE VIRTUAL TABLE items_fts USING fts5 (
        title, title_en, raw_summary, summary_en, full_text, full_text_en,
        cve_ids, notes,
        content='items', content_rowid='pk',
        tokenize="unicode61 remove_diacritics 2"
    );
    CREATE TRIGGER items_fts_insert AFTER INSERT ON items BEGIN
        INSERT INTO items_fts (rowid, title, title_en, raw_summary, summary_en,
                               full_text, full_text_en, cve_ids, notes)
        VALUES (new.pk, new.title, new.title_en, new.raw_summary, new.summary_en,
                new.full_text, new.full_text_en, new.cve_ids, new.notes);
    END;
    CREATE TRIGGER items_fts_delete AFTER DELETE ON items BEGIN
        INSERT INTO items_fts (items_fts, rowid, title, title_en, raw_summary,
                               summary_en, full_text, full_text_en, cve_ids, notes)
        VALUES ('delete', old.pk, old.title, old.title_en, old.raw_summary,
                old.summary_en, old.full_text, old.full_text_en, old.cve_ids,
                old.notes);
    END;
    CREATE TRIGGER items_fts_update AFTER UPDATE OF
        title, title_en, raw_summary, summary_en, full_text, full_text_en,
        cve_ids, notes ON items
    BEGIN
        INSERT INTO items_fts (items_fts, rowid, title, title_en, raw_summary,
                               summary_en, full_text, full_text_en, cve_ids, notes)
        VALUES ('delete', old.pk, old.title, old.title_en, old.raw_summary,
                old.summary_en, old.full_text, old.full_text_en, old.cve_ids,
                old.notes);
        INSERT INTO items_fts (rowid, title, title_en, raw_summary, summary_en,
                               full_text, full_text_en, cve_ids, notes)
        VALUES (new.pk, new.title, new.title_en, new.raw_summary, new.summary_en,
                new.full_text, new.full_text_en, new.cve_ids, new.notes);
    END;

    CREATE TABLE cves (
        id              TEXT PRIMARY KEY,
        description     TEXT NOT NULL DEFAULT '',
        published_at    INTEGER,
        modified_at     INTEGER,
        cvss3_score     REAL,
        cvss3_vector    TEXT,
        cvss4_score     REAL,
        cvss4_vector    TEXT,
        cwes            TEXT NOT NULL DEFAULT '[]',
        products        TEXT NOT NULL DEFAULT '[]',
        refs            TEXT NOT NULL DEFAULT '[]',
        has_patch       INTEGER NOT NULL DEFAULT 0,
        epss            REAL,
        epss_percentile REAL,
        kev_added       INTEGER,
        kev_ransomware  INTEGER NOT NULL DEFAULT 0,
        exploits        TEXT NOT NULL DEFAULT '[]',
        nvd_checked_at  INTEGER,
        epss_checked_at INTEGER
    );
    CREATE TABLE item_cves (
        item_id TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
        cve_id  TEXT NOT NULL,
        PRIMARY KEY (item_id, cve_id)
    ) WITHOUT ROWID;
    CREATE INDEX item_cves_by_cve ON item_cves (cve_id);

    -- kind: vendor, product, actor, malware, sector, target-country, platform
    CREATE TABLE item_entities (
        item_id TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
        kind    TEXT NOT NULL,
        value   TEXT NOT NULL,
        PRIMARY KEY (item_id, kind, value)
    ) WITHOUT ROWID;
    CREATE INDEX item_entities_by_value ON item_entities (kind, value);

    CREATE TABLE translations (
        text_hash   TEXT NOT NULL,
        source_lang TEXT NOT NULL,
        target_lang TEXT NOT NULL,
        engine      TEXT NOT NULL,
        text        TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (text_hash, source_lang, target_lang, engine)
    ) WITHOUT ROWID;

    CREATE TABLE source_health (
        source_id            TEXT PRIMARY KEY,
        last_attempt_at      INTEGER NOT NULL,
        last_success_at      INTEGER,
        last_error_at        INTEGER,
        last_error           TEXT NOT NULL DEFAULT '',
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        item_count           INTEGER NOT NULL DEFAULT 0,
        duration_ms          INTEGER NOT NULL DEFAULT 0,
        fingerprint          TEXT,
        etag                 TEXT,
        last_modified        TEXT
    );

    CREATE TABLE settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE saved_views (
        name       TEXT PRIMARY KEY,
        filters    TEXT NOT NULL,
        created_at INTEGER NOT NULL
    ) WITHOUT ROWID;
    """,
    """
    -- What the text of an item claims (JSON), and the fingerprint of the rules
    -- that it was analyzed with. NULL means that it has to be analyzed.
    ALTER TABLE items ADD COLUMN signals TEXT NOT NULL DEFAULT '{}';
    ALTER TABLE items ADD COLUMN analyzed_with TEXT;
    CREATE INDEX items_by_analysis ON items (analyzed_with);

    -- 1: the item is about this CVE. 0: it only mentions it.
    ALTER TABLE item_cves ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 1;

    ALTER TABLE cves ADD COLUMN ssvc_exploitation TEXT;
    ALTER TABLE cves ADD COLUMN has_exploit_ref INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE cves DROP COLUMN exploits;

    -- origin: exploitdb, metasploit, github:<year>
    CREATE TABLE exploits (
        origin       TEXT    NOT NULL,
        ref          TEXT    NOT NULL,
        cve_id       TEXT    NOT NULL,
        title        TEXT    NOT NULL,
        url          TEXT    NOT NULL,
        published_at INTEGER,
        verified     INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (origin, ref, cve_id)
    ) WITHOUT ROWID;
    CREATE INDEX exploits_by_cve ON exploits (cve_id);

    -- Progress of each enrichment feed.
    CREATE TABLE sync_state (
        name      TEXT PRIMARY KEY,
        synced_at INTEGER NOT NULL,
        etag      TEXT
    ) WITHOUT ROWID;

    -- Schema 1 stored EPSS scores as if they were news.
    DELETE FROM items WHERE source_id = 'epss';
    """,
    """
    -- The translator that produced title_en and summary_en.
    ALTER TABLE items ADD COLUMN translated_with TEXT;
    -- The last attempt to read the article from its page. No error: it worked.
    ALTER TABLE items ADD COLUMN article_checked_at INTEGER;
    ALTER TABLE items ADD COLUMN article_error TEXT NOT NULL DEFAULT '';
    -- Translations are kept with their items instead.
    DROP TABLE translations;
    """,
)


class DatabaseTooNewError(RuntimeError):
    """The file was written by a newer version of the application."""


@dataclass(frozen=True, slots=True)
class SourceHealth:
    source_id: str
    last_attempt_at: datetime
    last_success_at: datetime | None
    last_error_at: datetime | None
    last_error: str
    consecutive_failures: int
    item_count: int
    duration_ms: int


def to_epoch(moment: datetime | None) -> int | None:
    return None if moment is None else int(moment.timestamp())


def _moment(epoch: int | None) -> datetime | None:
    return None if epoch is None else datetime.fromtimestamp(epoch, UTC)


def fts_query(text: str) -> str:
    """Turn free text into a safe FTS5 query matching every word.

    Each term is quoted, so ``CVE-2026-1234`` is a phrase rather than a syntax
    error. The last one also matches as a prefix, for search-as-you-type.
    """
    terms = re.findall(r'"([^"]+)"|(\S+)', text)
    words = [w for quoted, bare in terms if (w := (quoted or bare).replace('"', ""))]
    if not words:
        return ""
    return " ".join(f'"{w}"' for w in words) + "*"


class Database:
    """One SQLite connection. Use a separate instance in each thread."""

    def __init__(self, path: Path | str) -> None:
        self.connection = sqlite3.connect(path, timeout=30, autocommit=True)
        self.connection.row_factory = sqlite3.Row
        try:
            self.connection.execute("PRAGMA foreign_keys = ON")
            self.connection.execute("PRAGMA journal_mode = WAL")
            self.connection.execute("PRAGMA synchronous = NORMAL")
            self._migrate()
        except BaseException:
            self.connection.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self.connection.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Run a block atomically, taking the write lock up front."""
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.connection.execute("COMMIT")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise

    @property
    def schema_version(self) -> int:
        return self.connection.execute("PRAGMA user_version").fetchone()[0]

    def _migrate(self) -> None:
        if self.schema_version > len(_MIGRATIONS):
            raise DatabaseTooNewError(
                f"database schema is version {self.schema_version}, but this version "
                f"of CyberWatch only knows up to {len(_MIGRATIONS)}; please upgrade"
            )
        while (version := self.schema_version) < len(_MIGRATIONS):
            with self.transaction():
                # Checked again under the lock: another process may have won.
                if self.schema_version != version:
                    continue
                log.info("Migrating database to schema %d", version + 1)
                for statement in _statements(_MIGRATIONS[version]):
                    self.connection.execute(statement)
                self.connection.execute(f"PRAGMA user_version = {version + 1}")

    # -- Fetch results -----------------------------------------------------

    def save_result(self, result: FetchResult, *, oldest: datetime | None = None) -> int:
        """Store a source's items and health atomically. Returns the new-item count.

        Items published before ``oldest`` are left out: feeds keep offering what
        :meth:`delete_old_items` has removed.

        Items and HTTP validators belong together: were an ETag kept without
        its items, the next 304 would hide them for good.
        """
        now = result.started_at
        wanted = result.items if result.source.purpose is Purpose.ITEMS else []
        items = [
            normalize(raw, result.source, now)
            for raw in wanted
            if not (oldest and raw.published_at and raw.published_at < oldest)
        ]
        with self.transaction():
            new = self._upsert_items(items)
            self._record_health(result)
        return new

    def delete_old_items(self, before: datetime) -> int:
        """Delete old items, except those starred or with notes. Returns how many."""
        cursor = self.connection.execute(
            "DELETE FROM items WHERE sort_date < ? AND NOT is_starred AND notes = ''",
            (to_epoch(before),),
        )
        return cursor.rowcount

    def _upsert_items(self, items: Iterable[Item]) -> int:
        """Insert items; refresh those that their own source has since revised."""
        before = self.count_items()
        self.connection.executemany(
            """
            INSERT INTO items (id, source_id, url, country, language, title,
                               raw_summary, full_text, author, tags,
                               published_at, fetched_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (id) DO UPDATE SET
                title        = excluded.title,
                raw_summary  = excluded.raw_summary,
                full_text    = CASE excluded.full_text WHEN '' THEN full_text
                                                       ELSE excluded.full_text END,
                language     = excluded.language,
                tags         = excluded.tags,
                published_at = COALESCE(excluded.published_at, published_at),
                -- Derived from the old text: to be computed again.
                title_en     = NULL,
                summary_en   = NULL,
                full_text_en = NULL,
                translated_with = NULL,
                digest       = NULL,
                article_checked_at = NULL,
                article_error = '',
                analyzed_with = NULL
            WHERE source_id = excluded.source_id
              AND (title <> excluded.title OR raw_summary <> excluded.raw_summary)
            """,
            [
                (
                    i.id,
                    i.source_id,
                    i.url,
                    i.country,
                    i.language,
                    i.title,
                    i.raw_summary,
                    i.full_text,
                    i.author,
                    json.dumps(i.tags, ensure_ascii=False),
                    to_epoch(i.published_at),
                    to_epoch(i.fetched_at),
                )
                for i in items
            ],
        )
        return self.count_items() - before

    def _record_health(self, result: FetchResult) -> None:
        source_id, now = result.source.id, to_epoch(result.started_at)
        duration = round(result.duration_seconds * 1000)
        if result.status is FetchStatus.ERROR:
            self.connection.execute(
                """
                INSERT INTO source_health (source_id, last_attempt_at, last_error_at,
                                           last_error, consecutive_failures, duration_ms)
                VALUES (:id, :now, :now, :error, 1, :duration)
                ON CONFLICT (source_id) DO UPDATE SET
                    last_attempt_at = :now, last_error_at = :now, last_error = :error,
                    consecutive_failures = consecutive_failures + 1,
                    duration_ms = :duration
                """,
                {"id": source_id, "now": now, "error": result.error, "duration": duration},
            )
            return
        self.connection.execute(
            """
            INSERT INTO source_health (source_id, last_attempt_at, last_success_at,
                                       duration_ms)
            VALUES (:id, :now, :now, :duration)
            ON CONFLICT (source_id) DO UPDATE SET
                last_attempt_at = :now, last_success_at = :now,
                consecutive_failures = 0, duration_ms = :duration
            """,
            {"id": source_id, "now": now, "duration": duration},
        )
        if result.status is not FetchStatus.NOT_MODIFIED:
            validators = result.validators
            self.connection.execute(
                """
                UPDATE source_health
                SET item_count = ?, fingerprint = ?, etag = ?, last_modified = ?
                WHERE source_id = ?
                """,
                (
                    len(result.items),
                    validators and validators.fingerprint,
                    validators and validators.etag,
                    validators and validators.last_modified,
                    source_id,
                ),
            )

    def load_validators(self) -> dict[str, CacheValidators]:
        """HTTP validators of every source that has some, by source id."""
        rows = self.connection.execute(
            "SELECT source_id, fingerprint, etag, last_modified FROM source_health "
            "WHERE fingerprint IS NOT NULL"
        )
        return {
            row["source_id"]: CacheValidators(
                fingerprint=row["fingerprint"],
                etag=row["etag"],
                last_modified=row["last_modified"],
            )
            for row in rows
        }

    def load_health(self) -> dict[str, SourceHealth]:
        """Last known state of every source ever fetched, by source id."""
        return {
            row["source_id"]: SourceHealth(
                source_id=row["source_id"],
                last_attempt_at=datetime.fromtimestamp(row["last_attempt_at"], UTC),
                last_success_at=_moment(row["last_success_at"]),
                last_error_at=_moment(row["last_error_at"]),
                last_error=row["last_error"],
                consecutive_failures=row["consecutive_failures"],
                item_count=row["item_count"],
                duration_ms=row["duration_ms"],
            )
            for row in self.connection.execute("SELECT * FROM source_health")
        }

    # -- Analysis ----------------------------------------------------------

    def source_ids(self) -> list[str]:
        """Every source with stored items, even if it was removed since."""
        rows = self.connection.execute("SELECT DISTINCT source_id FROM items ORDER BY 1")
        return [row["source_id"] for row in rows]

    def items_to_analyze(self, source_id: str, fingerprint: str) -> list[sqlite3.Row]:
        """Items of a source that are new, were revised, or used different rules."""
        return self.connection.execute(
            """
            SELECT id, url, language, title, raw_summary, full_text, tags
            FROM items WHERE source_id = ? AND analyzed_with IS NOT ?
            """,
            (source_id, fingerprint),
        ).fetchall()

    def save_analyses(self, analyses: dict[str, Analysis], fingerprint: str) -> None:
        """Store the analysis of each item id, replacing any previous one."""
        ids = [(item_id,) for item_id in analyses]
        with self.transaction():
            self.connection.executemany("DELETE FROM item_cves WHERE item_id = ?", ids)
            self.connection.executemany("DELETE FROM item_entities WHERE item_id = ?", ids)
            self.connection.executemany(
                "INSERT INTO item_cves (item_id, cve_id, is_primary) VALUES (?, ?, ?)",
                [
                    (item_id, cve_id, is_primary)
                    for item_id, a in analyses.items()
                    for cves, is_primary in ((a.primary_cves, 1), (a.mentioned_cves, 0))
                    for cve_id in cves
                ],
            )
            self.add_entities(
                (item_id, kind, value)
                for item_id, a in analyses.items()
                for kind, value in a.entities
            )
            self.connection.executemany(
                """
                UPDATE items SET item_type = ?, language = COALESCE(?, language),
                                 signals = ?, cve_ids = ?, analyzed_with = ?
                WHERE id = ?
                """,
                [
                    (
                        a.item_type,
                        a.language,
                        json.dumps(
                            {
                                "exploited": a.says_exploited,
                                "public_exploit": a.says_public_exploit,
                                "cvss": a.stated_cvss,
                                "level": a.stated_level,
                                "alert": a.official_alert,
                            }
                        ),
                        " ".join((*a.primary_cves, *a.mentioned_cves)),
                        fingerprint,
                        item_id,
                    )
                    for item_id, a in analyses.items()
                ],
            )

    def add_entities(self, rows: Iterable[tuple[str, str, str]]) -> None:
        """Add (item id, kind, value) rows, skipping those already there."""
        self.connection.executemany(
            "INSERT OR IGNORE INTO item_entities (item_id, kind, value) VALUES (?, ?, ?)",
            rows,
        )

    # -- Texts -------------------------------------------------------------

    def articles_to_read(
        self,
        source_ids: Sequence[str],
        *,
        since: datetime,
        retry_before: datetime,
        limit: int,
        levels: Sequence[str] = (),
        without_cves: bool = False,
        shorter_than: int | None = None,
    ) -> list[sqlite3.Row]:
        """Items whose page was not read, or failed before ``retry_before``. Best first."""
        conditions = [f"source_id IN ({_marks(source_ids)})"]
        parameters: list[Any] = [*source_ids]
        if levels:
            conditions.append(f"level IN ({_marks(levels)})")
            parameters += levels
        if without_cves:
            conditions.append("NOT EXISTS (SELECT 1 FROM item_cves WHERE item_id = items.id)")
        if shorter_than is not None:
            conditions.append("length(full_text) < ?")
            parameters.append(shorter_than)
        return self.connection.execute(
            f"""
            SELECT id, url FROM items
            WHERE (article_checked_at IS NULL OR (article_error <> '' AND article_checked_at < ?))
              AND sort_date >= ? AND {" AND ".join(conditions)}
            ORDER BY score DESC, sort_date DESC LIMIT ?
            """,
            (to_epoch(retry_before), to_epoch(since), *parameters, limit),
        ).fetchall()

    def save_article(self, item_id: str, text: str, error: str, now: datetime) -> None:
        """Store what was read from the page of an item, unless the feed gave more."""
        with self.transaction():
            self.connection.execute(
                "UPDATE items SET article_checked_at = ?, article_error = ? WHERE id = ?",
                (to_epoch(now), error, item_id),
            )
            self.connection.execute(
                """
                UPDATE items SET full_text = :text, full_text_en = NULL, digest = NULL,
                                 analyzed_with = NULL
                WHERE id = :id AND length(full_text) < length(:text)
                """,
                {"id": item_id, "text": text},
            )

    def items_to_translate(self, languages: Iterable[str], engine: str) -> list[sqlite3.Row]:
        """Items not translated yet, or translated with other settings."""
        languages = sorted(languages)
        return self.connection.execute(
            f"""
            SELECT id, language, title, raw_summary FROM items
            WHERE language IN ({_marks(languages)}) AND translated_with IS NOT ?
            ORDER BY score DESC, sort_date DESC
            """,
            (*languages, engine),
        ).fetchall()

    def save_translations(self, rows: Sequence[tuple[str, str, str, str]]) -> None:
        """Store (title, summary, engine, item id) rows."""
        with self.transaction():
            # What else the previous engine translated is out of date too.
            self.connection.executemany(
                """
                UPDATE items SET title_en = ?, summary_en = ?, translated_with = ?,
                                 full_text_en = NULL, digest = NULL
                WHERE id = ?
                """,
                rows,
            )

    def save_full_translation(self, item_id: str, text: str) -> None:
        self.connection.execute(
            "UPDATE items SET full_text_en = ? WHERE id = ?", (text, item_id)
        )

    def items_to_summarize(
        self, source_ids: Sequence[str], *, since: datetime, limit: int
    ) -> list[sqlite3.Row]:
        """Important recent items without a summary, the best first."""
        return self.connection.execute(
            f"""
            SELECT * FROM items
            WHERE digest IS NULL AND level IN ('critical', 'high') AND sort_date >= ?
              AND source_id IN ({_marks(source_ids)})
              AND (raw_summary <> '' OR full_text <> '')
            ORDER BY score DESC, sort_date DESC LIMIT ?
            """,
            (to_epoch(since), *source_ids, limit),
        ).fetchall()

    def save_summary(self, item_id: str, digest: str) -> None:
        self.connection.execute("UPDATE items SET digest = ? WHERE id = ?", (digest, item_id))

    def get_item(self, item_id: str) -> sqlite3.Row:
        """One item. Raises ``KeyError`` if it does not exist."""
        row = self.connection.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        if row is None:
            raise KeyError(item_id)
        return row

    def find_items(self, prefix: str) -> list[str]:
        """Ids starting with ``prefix``. At most two: enough to tell if it is unique."""
        rows = self.connection.execute(
            "SELECT id FROM items WHERE substr(id, 1, length(:prefix)) = :prefix LIMIT 2",
            {"prefix": prefix},
        )
        return [row["id"] for row in rows]

    # -- Ranking -----------------------------------------------------------

    def items_to_rank(self) -> list[sqlite3.Row]:
        return self.connection.execute(
            """
            SELECT id, source_id, url, title, title_en, language, item_type, signals, sort_date
            FROM items WHERE item_type IS NOT NULL
            """
        ).fetchall()

    def cves_by_item(self) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """CVEs that each item is about, and those that it only mentions."""
        primary: defaultdict[str, list[str]] = defaultdict(list)
        mentioned: defaultdict[str, list[str]] = defaultdict(list)
        for item_id, cve_id, is_primary in self.connection.execute(
            "SELECT item_id, cve_id, is_primary FROM item_cves"
        ):
            (primary if is_primary else mentioned)[item_id].append(cve_id)
        return dict(primary), dict(mentioned)

    def entities_by_item(self) -> dict[str, dict[str, set[str]]]:
        """Entities of each item, by kind."""
        entities: dict[str, dict[str, set[str]]] = {}
        for item_id, kind, value in self.connection.execute(
            "SELECT item_id, kind, value FROM item_entities"
        ):
            entities.setdefault(item_id, {}).setdefault(kind, set()).add(value)
        return entities

    def save_scores(self, rows: Iterable[tuple[str, float, str, str, str]]) -> None:
        """Store (cluster id, score, level, details, item id) rows that changed."""
        with self.transaction():
            self.connection.executemany(
                """
                UPDATE items SET cluster_id = new.cluster_id, score = new.score,
                                 level = new.level, score_details = new.details
                FROM (SELECT ? AS cluster_id, ? AS score, ? AS level, ? AS details,
                             ? AS id) AS new
                WHERE items.id = new.id
                  AND (items.cluster_id, items.score, items.level, items.score_details)
                      IS NOT (new.cluster_id, new.score, new.level, new.details)
                """,
                rows,
            )

    # -- Settings ----------------------------------------------------------

    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.connection.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
        return default if row is None else json.loads(row["value"])

    def set_setting(self, key: str, value: Any) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (key, json.dumps(value, ensure_ascii=False)),
        )

    # -- Queries -----------------------------------------------------------

    def top_stories(
        self, *, limit: int = 20, levels: Iterable[str] = (), since: datetime | None = None
    ) -> list[sqlite3.Row]:
        """The best item of each cluster, by score and then by date.

        ``since`` keeps the stories with any item from then on. Adds ``others``:
        how many more items tell the same story.
        """
        levels = list(levels)
        level_filter = f"AND level IN ({_marks(levels)})" if levels else ""
        return self.connection.execute(
            f"""
            SELECT * FROM (
                SELECT *,
                       COUNT(*) OVER (PARTITION BY cluster_id) - 1 AS others,
                       MAX(sort_date) OVER (PARTITION BY cluster_id) AS latest,
                       ROW_NUMBER() OVER (PARTITION BY cluster_id
                                          ORDER BY score DESC, sort_date DESC) AS place
                FROM items WHERE score IS NOT NULL
            )
            WHERE place = 1 AND latest >= ? {level_filter}
            ORDER BY score DESC, sort_date DESC LIMIT ?
            """,
            (to_epoch(since) or 0, *levels, limit),
        ).fetchall()

    def count_items(self) -> int:
        return self.connection.execute("SELECT COUNT(*) FROM items").fetchone()[0]

    def search(self, text: str, limit: int = 50) -> list[sqlite3.Row]:
        """Items matching every word of ``text``, newest first."""
        query = fts_query(text)
        if not query:
            return []
        return self.connection.execute(
            """
            SELECT items.* FROM items_fts JOIN items ON items.pk = items_fts.rowid
            WHERE items_fts MATCH ? ORDER BY items.sort_date DESC LIMIT ?
            """,
            (query, limit),
        ).fetchall()


def _marks(values: Sequence[Any]) -> str:
    return ",".join("?" * len(values))


def _statements(script: str) -> Iterator[str]:
    """Split a SQL script, keeping trigger bodies whole.

    ``executescript`` is avoided because it commits the open transaction.
    """
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            yield pending
            pending = ""
    if pending.strip():
        raise ValueError(f"incomplete SQL statement: {pending.strip()[:80]}")
