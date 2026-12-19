"""Storage of CVE data and public exploit references."""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from cyberwatch.core.db import Database, to_epoch
from cyberwatch.core.models import CveRecord, EpssScore, ExploitRef, KevEntry
from cyberwatch.core.scoring import CveFacts


class CveStore:
    """CVE tables of a :class:`Database`.

    A CVE is *tracked* when some stored item names it. Only those are looked up.
    """

    def __init__(self, db: Database) -> None:
        self._db = db
        self._conn = db.connection

    # -- Sync state --------------------------------------------------------

    def sync_state(self, name: str) -> tuple[datetime | None, str | None]:
        """When a feed was last synced, and its ETag."""
        row = self._conn.execute(
            "SELECT synced_at, etag FROM sync_state WHERE name = ?", (name,)
        ).fetchone()
        if row is None:
            return None, None
        return datetime.fromtimestamp(row["synced_at"], UTC), row["etag"]

    def set_sync_state(self, name: str, at: datetime, etag: str | None = None) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO sync_state (name, synced_at, etag) VALUES (?, ?, ?)",
            (name, to_epoch(at), etag),
        )

    # -- Work lists --------------------------------------------------------

    def tracked(self) -> set[str]:
        return {r[0] for r in self._conn.execute("SELECT DISTINCT cve_id FROM item_cves")}

    def missing_from_nvd(self, now: datetime, retry_after: timedelta) -> list[str]:
        """Tracked CVEs to look up in NVD, those of the newest items first.

        CVEs that NVD does not know yet are tried again after ``retry_after``.
        """
        rows = self._conn.execute(
            """
            SELECT item_cves.cve_id
            FROM item_cves
            JOIN items ON items.id = item_cves.item_id
            LEFT JOIN cves ON cves.id = item_cves.cve_id
            WHERE cves.nvd_checked_at IS NULL
               OR (cves.description = '' AND cves.nvd_checked_at < ?)
            GROUP BY item_cves.cve_id
            ORDER BY MAX(item_cves.is_primary) DESC, MAX(items.sort_date) DESC
            """,
            (to_epoch(now - retry_after),),
        )
        return [r[0] for r in rows]

    def missing_epss(self, now: datetime, max_age: timedelta) -> list[str]:
        """Tracked CVEs whose EPSS score is unknown or out of date."""
        rows = self._conn.execute(
            """
            SELECT DISTINCT item_cves.cve_id
            FROM item_cves LEFT JOIN cves ON cves.id = item_cves.cve_id
            WHERE cves.epss_checked_at IS NULL OR cves.epss_checked_at < ?
            """,
            (to_epoch(now - max_age),),
        )
        return sorted(r[0] for r in rows)

    def forget_nvd_checks(self) -> None:
        """Make every CVE be looked up again."""
        self._conn.execute("UPDATE cves SET nvd_checked_at = NULL")

    # -- Updates -----------------------------------------------------------

    def save_nvd(
        self, records: Iterable[CveRecord], checked: Iterable[str], now: datetime
    ) -> None:
        """Store NVD records, and note which ids were asked for."""
        with self._db.transaction():
            self._conn.executemany(
                """
                INSERT INTO cves (id, nvd_checked_at) VALUES (?, ?)
                ON CONFLICT (id) DO UPDATE SET nvd_checked_at = excluded.nvd_checked_at
                """,
                [(cve_id, to_epoch(now)) for cve_id in checked],
            )
            self._conn.executemany(
                """
                INSERT INTO cves (id, description, published_at, modified_at, cvss3_score,
                                  cvss3_vector, cvss4_score, cvss4_vector, cwes, products,
                                  refs, has_patch, has_exploit_ref, ssvc_exploitation,
                                  nvd_checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET
                    description = excluded.description,
                    published_at = excluded.published_at,
                    modified_at = excluded.modified_at,
                    cvss3_score = excluded.cvss3_score,
                    cvss3_vector = excluded.cvss3_vector,
                    cvss4_score = excluded.cvss4_score,
                    cvss4_vector = excluded.cvss4_vector,
                    cwes = excluded.cwes,
                    products = excluded.products,
                    refs = excluded.refs,
                    has_patch = excluded.has_patch,
                    has_exploit_ref = excluded.has_exploit_ref,
                    ssvc_exploitation = excluded.ssvc_exploitation,
                    nvd_checked_at = excluded.nvd_checked_at
                """,
                [
                    (
                        r.id,
                        r.description,
                        to_epoch(r.published_at),
                        to_epoch(r.modified_at),
                        r.cvss3_score,
                        r.cvss3_vector,
                        r.cvss4_score,
                        r.cvss4_vector,
                        json.dumps(r.cwes),
                        json.dumps(r.products, ensure_ascii=False),
                        json.dumps(r.references),
                        r.has_patch,
                        r.has_exploit_reference,
                        r.ssvc_exploitation,
                        to_epoch(now),
                    )
                    for r in records
                ],
            )

    def save_epss(
        self, scores: Iterable[EpssScore], checked: Iterable[str], now: datetime
    ) -> None:
        """Store EPSS scores, and note which ids were asked for."""
        with self._db.transaction():
            self._conn.executemany(
                """
                INSERT INTO cves (id, epss_checked_at) VALUES (?, ?)
                ON CONFLICT (id) DO UPDATE SET epss_checked_at = excluded.epss_checked_at
                """,
                [(cve_id, to_epoch(now)) for cve_id in checked],
            )
            self._conn.executemany(
                "UPDATE cves SET epss = ?, epss_percentile = ? WHERE id = ?",
                [(s.probability, s.percentile, s.cve_id) for s in scores],
            )

    def replace_kev(self, entries: Iterable[KevEntry]) -> None:
        """Store the whole catalog. CISA occasionally removes entries."""
        with self._db.transaction():
            self._conn.execute(
                "UPDATE cves SET kev_added = NULL, kev_ransomware = 0 "
                "WHERE kev_added IS NOT NULL"
            )
            self._conn.executemany(
                """
                INSERT INTO cves (id, kev_added, kev_ransomware) VALUES (?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET
                    kev_added = excluded.kev_added, kev_ransomware = excluded.kev_ransomware
                """,
                [(e.cve_id, to_epoch(e.added_at) or 0, e.ransomware) for e in entries],
            )

    def replace_exploits(self, origin: str, refs: Iterable[ExploitRef]) -> None:
        """Store everything that one exploit index contains."""
        with self._db.transaction():
            self._conn.execute("DELETE FROM exploits WHERE origin = ?", (origin,))
            self._conn.executemany(
                """
                INSERT OR IGNORE INTO exploits
                    (origin, ref, cve_id, title, url, published_at, verified)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        origin,
                        r.ref,
                        r.cve_id,
                        r.title,
                        r.url,
                        to_epoch(r.published_at),
                        r.verified,
                    )
                    for r in refs
                ],
            )

    def link_exploitdb_items(self) -> None:
        """Link Exploit-DB items to their CVEs, which their feed leaves out."""
        with self._db.transaction():
            self._conn.execute(
                """
                INSERT OR IGNORE INTO item_cves (item_id, cve_id, is_primary)
                SELECT items.id, exploits.cve_id, 1
                FROM items JOIN exploits ON exploits.url = items.url
                WHERE exploits.origin = 'exploitdb' AND items.source_id = 'exploit-db'
                """
            )
            self._conn.execute(
                """
                UPDATE items SET cve_ids = linked.ids
                FROM (SELECT item_id, group_concat(cve_id, ' ') AS ids
                      FROM item_cves GROUP BY item_id) AS linked
                WHERE linked.item_id = items.id AND items.source_id = 'exploit-db'
                  AND items.cve_ids <> linked.ids
                """
            )

    # -- Reading -----------------------------------------------------------

    def facts(self) -> dict[str, CveFacts]:
        """Scoring data of every tracked CVE that something is known about."""
        origins: defaultdict[str, set[str]] = defaultdict(set)
        for origin, cve_id in self._conn.execute(
            "SELECT DISTINCT origin, cve_id FROM exploits "
            "WHERE cve_id IN (SELECT cve_id FROM item_cves)"
        ):
            origins[cve_id].add(origin.split(":")[0])
        rows = self._conn.execute(
            """
            SELECT id, COALESCE(MAX(cvss3_score, cvss4_score), cvss3_score, cvss4_score) AS cvss,
                   epss, kev_added, kev_ransomware, ssvc_exploitation, has_exploit_ref
            FROM cves WHERE id IN (SELECT cve_id FROM item_cves)
            """
        )
        facts = {
            row["id"]: CveFacts(
                id=row["id"],
                cvss=row["cvss"],
                epss=row["epss"],
                in_kev=row["kev_added"] is not None,
                kev_ransomware=bool(row["kev_ransomware"]),
                ssvc_exploitation=row["ssvc_exploitation"],
                has_exploit_reference=bool(row["has_exploit_ref"]),
                exploit_origins=frozenset(origins.pop(row["id"], ())),
            )
            for row in rows
        }
        for cve_id, names in origins.items():
            facts[cve_id] = CveFacts(id=cve_id, exploit_origins=frozenset(names))
        return facts

    def products_by_item(self) -> Iterable[tuple[str, list[list[str]], list[str]]]:
        """For each CVE an item is about: item id, (vendor, product) pairs, CWEs."""
        rows = self._conn.execute(
            """
            SELECT item_cves.item_id, cves.products, cves.cwes
            FROM item_cves JOIN cves ON cves.id = item_cves.cve_id
            WHERE item_cves.is_primary AND (cves.products <> '[]' OR cves.cwes <> '[]')
            """
        )
        for row in rows:
            yield row["item_id"], json.loads(row["products"]), json.loads(row["cwes"])

    def get(self, cve_id: str) -> sqlite3.Row | None:
        return self._conn.execute("SELECT * FROM cves WHERE id = ?", (cve_id,)).fetchone()

    def exploits(self, cve_id: str) -> list[sqlite3.Row]:
        return self._conn.execute(
            "SELECT * FROM exploits WHERE cve_id = ? ORDER BY origin DESC, ref", (cve_id,)
        ).fetchall()

    def items(self, cve_id: str) -> list[sqlite3.Row]:
        """Items naming a CVE, those that are about it first."""
        return self._conn.execute(
            """
            SELECT items.*, item_cves.is_primary
            FROM items JOIN item_cves ON item_cves.item_id = items.id
            WHERE item_cves.cve_id = ?
            ORDER BY item_cves.is_primary DESC, items.sort_date DESC
            """,
            (cve_id,),
        ).fetchall()
