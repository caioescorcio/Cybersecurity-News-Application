"""The numbers of the dashboard. A story is a group of items about the same thing."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from cyberwatch.core.db import Database, to_epoch
from cyberwatch.core.models import ItemType

TREND_DAYS = 30
CVE_DAYS = 7
MAX_BARS = 10
MAX_CVES = 10
#: Items that tell that somebody was attacked.
ATTACKS = (ItemType.INCIDENT, ItemType.RANSOMWARE, ItemType.DATA_BREACH, ItemType.APT)


@dataclass(frozen=True, slots=True, kw_only=True)
class TopCve:
    id: str
    cvss: float | None
    epss: float | None
    in_kev: bool
    items: int
    #: Title of the most critical item about it.
    title: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Stats:
    last_day: int
    last_week: int
    critical_last_week: int
    kev_last_week: int
    #: Critical and high stories of each of the last 30 days, the oldest first.
    trend: list[tuple[date, int]]
    vendors: list[tuple[str, int]]
    attacked: list[tuple[str, int]]
    cves: list[TopCve]


def compute_stats(db: Database, now: datetime | None = None) -> Stats:
    now = now or datetime.now(UTC)
    day, week, month = (to_epoch(now - timedelta(days=d)) for d in (1, 7, TREND_DAYS))

    def count(condition: str, *parameters: object) -> int:
        return db.connection.execute(
            f"SELECT COUNT(DISTINCT cluster_id) FROM items WHERE {condition}", parameters
        ).fetchone()[0]

    return Stats(
        last_day=count("sort_date >= ?", day),
        last_week=count("sort_date >= ?", week),
        critical_last_week=count("sort_date >= ? AND level = 'critical'", week),
        kev_last_week=db.connection.execute(
            "SELECT COUNT(*) FROM cves WHERE kev_added >= ?", (week,)
        ).fetchone()[0],
        trend=_trend(db, now),
        vendors=_top_entities(db, "vendor", month),
        attacked=_top_entities(db, "target-country", month, ATTACKS),
        cves=_top_cves(db, to_epoch(now - timedelta(days=CVE_DAYS))),
    )


def _trend(db: Database, now: datetime) -> list[tuple[date, int]]:
    """Days are those of the user's clock. A story counts on the day it began."""
    today = now.astimezone().date()
    days = [today - timedelta(days=n) for n in reversed(range(TREND_DAYS))]
    counts = dict(
        db.connection.execute(
            """
            SELECT date(began, 'unixepoch', 'localtime') AS day, COUNT(*) FROM (
                SELECT MIN(sort_date) AS began FROM items
                WHERE level IN ('critical', 'high') GROUP BY cluster_id
            ) WHERE began >= ? GROUP BY day
            """,
            (to_epoch(now - timedelta(days=TREND_DAYS + 1)),),
        ).fetchall()
    )
    return [(d, counts.get(d.isoformat(), 0)) for d in days]


def _top_entities(
    db: Database, kind: str, since: int | None, types: tuple[ItemType, ...] = ()
) -> list[tuple[str, int]]:
    wanted = f"AND item_type IN ({','.join('?' * len(types))})" if types else ""
    rows = db.connection.execute(
        f"""
        SELECT value, COUNT(DISTINCT cluster_id) AS stories
        FROM item_entities JOIN items ON items.id = item_id
        WHERE kind = ? AND sort_date >= ? {wanted}
        GROUP BY value ORDER BY stories DESC, value LIMIT ?
        """,
        (kind, since, *types, MAX_BARS),
    )
    return [(row[0], row[1]) for row in rows]


def _top_cves(db: Database, since: int | None) -> list[TopCve]:
    rows = db.connection.execute(
        """
        SELECT cve_id, COUNT(*) AS items, MAX(score) AS best, COALESCE(title_en, title) AS title,
               COALESCE(MAX(cvss3_score, cvss4_score), cvss3_score, cvss4_score) AS cvss,
               epss, kev_added IS NOT NULL AS in_kev
        FROM item_cves JOIN items ON items.id = item_id LEFT JOIN cves ON cves.id = cve_id
        WHERE is_primary AND sort_date >= ? AND score IS NOT NULL
        GROUP BY cve_id ORDER BY best DESC, epss DESC, cvss DESC, cve_id LIMIT ?
        """,  # SQLite takes the title from the row with the highest score.
        (since, MAX_CVES),
    )
    return [
        TopCve(
            id=row["cve_id"],
            cvss=row["cvss"],
            epss=row["epss"],
            in_kev=bool(row["in_kev"]),
            items=row["items"],
            title=row["title"],
        )
        for row in rows
    ]
