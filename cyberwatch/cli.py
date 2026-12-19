"""CyberWatch command line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import TextIO

from cyberwatch import __version__
from cyberwatch.core import paths
from cyberwatch.core.article import ArticleFetcher
from cyberwatch.core.config import load_sources
from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.db import Database
from cyberwatch.core.enrich import StepReport
from cyberwatch.core.http import HttpError, HttpFetcher
from cyberwatch.core.logging_setup import setup_logging
from cyberwatch.core.models import (
    LANGUAGE_NAMES,
    Country,
    FetchResult,
    FetchStatus,
    ItemType,
    Level,
    SourceConfig,
)
from cyberwatch.core.pipeline import WATCHLIST_SETTING, Pipeline
from cyberwatch.core.reader import OpenedItem, Reader
from cyberwatch.core.refresh import refresh
from cyberwatch.core.rules import Rules, load_rules
from cyberwatch.core.scoring import CveFacts
from cyberwatch.core.settings import load_settings
from cyberwatch.core.update import UpdateReport, install_models, update
from cyberwatch.nlp.models import MODELS, ModelError, ModelStore
from cyberwatch.nlp.translate import ArgosTranslator

#: A feed whose newest entry is older than this has probably been abandoned.
STALE_AFTER = timedelta(days=60)

#: Enough characters of an id to tell items apart.
SHORT_ID = 8


def age(moment: datetime | None, now: datetime) -> str:
    """Short relative age, such as ``3h`` or ``12d``."""
    if moment is None:
        return "-"
    seconds = (now - moment).total_seconds()
    if seconds < 0:
        return "future"
    if seconds < 3600:
        return f"{int(seconds // 60)}m"
    if seconds < 48 * 3600:
        return f"{int(seconds // 3600)}h"
    return f"{int(seconds // 86400)}d"


def remarks(result: FetchResult, now: datetime) -> list[str]:
    """Everything about a result that deserves the user's attention."""
    notes = [result.error] if result.error else []
    notes += result.warnings
    if result.newest and now - result.newest > STALE_AFTER:
        notes.append("stale: no recent entries")
    if result.newest and result.newest > now:
        notes.append("newest entry is in the future (wrong timezone?)")
    if result.items and not result.newest:
        notes.append("entries have no date")
    return notes


def print_report(results: Sequence[FetchResult], now: datetime, out: TextIO) -> None:
    """Print one line per source, then totals."""
    width = max((len(r.source.id) for r in results), default=0)
    print(
        f"{'STATUS':<12} {'SOURCE':<{width}} {'CC':<4} {'ITEMS':>5} {'TOTAL':>5} "
        f"{'NEWEST':>6} {'TIME':>6}  REMARKS",
        file=out,
    )
    order = list(Country)
    for r in sorted(results, key=lambda r: (order.index(r.source.country), r.source.id)):
        line = (
            f"{r.status.upper():<12} {r.source.id:<{width}} {r.source.country:<4} "
            f"{len(r.items):>5} {r.total_entries:>5} {age(r.newest, now):>6} "
            f"{r.duration_seconds:>5.1f}s  {'; '.join(remarks(r, now))}"
        )
        print(line.rstrip(), file=out)
    counts = Counter(r.status for r in results)
    summary = ", ".join(f"{counts[s]} {s}" for s in FetchStatus if counts[s])
    total = sum(len(r.items) for r in results)
    print(f"\n{len(results)} sources: {summary}. {total} items.", file=out)


def select_sources(
    sources: Sequence[SourceConfig], args: argparse.Namespace
) -> list[SourceConfig]:
    """Apply ``--source``, ``--country`` and ``--all``.

    Naming a source explicitly selects it even if it is disabled.
    """
    if args.source:
        known = {s.id: s for s in sources}
        if unknown := [i for i in args.source if i not in known]:
            raise SystemExit(
                f"Unknown source: {', '.join(unknown)}. "
                "Run 'python -m cyberwatch sources' to list them."
            )
        return [known[i] for i in dict.fromkeys(args.source)]
    return [
        s
        for s in sources
        if (s.enabled or args.all) and (not args.country or s.country in args.country)
    ]


class _Progress:
    """A single self-overwriting line on an interactive terminal."""

    def __init__(self, total: int) -> None:
        self._total, self._done = total, 0
        self._active = sys.stderr.isatty()

    def advance(self, result: FetchResult) -> None:
        self._done += 1
        self._write(f"[{self._done}/{self._total}] {result.source.id}")

    def step(self, name: str, done: int, total: int) -> None:
        self._write(f"{name}: {done}/{total}")

    def clear(self) -> None:
        self._write("")

    def _write(self, text: str) -> None:
        if self._active:
            print(f"\r{text:<60}\r", end="", file=sys.stderr, flush=True)


async def _update(
    db: Database,
    selected: Sequence[SourceConfig],
    sources: Sequence[SourceConfig],
    args: argparse.Namespace,
) -> UpdateReport:
    progress = _Progress(len(selected))
    report = await update(
        db,
        sources,
        selected,
        _rules(),
        enrich=not args.no_enrich,
        texts=not args.no_texts,
        on_source=progress.advance,
        on_progress=progress.step,
    )
    progress.clear()
    return report


def print_steps(steps: Sequence[StepReport], out: TextIO) -> None:
    for step in steps:
        print(f"{'OK' if step.ok else 'ERROR':<6} {step.name:<16} {step.detail}", file=out)


def _rules() -> Rules:
    rules, problems = load_rules(paths.config_dir())
    for problem in problems:
        print(f"Rule file ignored: {problem}", file=sys.stderr)
    return rules


def cmd_fetch(args: argparse.Namespace, sources: Sequence[SourceConfig]) -> int:
    selected = select_sources(sources, args)
    if not selected:
        print("No source matches.", file=sys.stderr)
        return 1
    if args.dry_run:
        progress = _Progress(len(selected))
        results = asyncio.run(refresh(selected, on_result=progress.advance))
        progress.clear()
        print_report(results, datetime.now(UTC), sys.stdout)
        print("Dry run: nothing was stored.")
    else:
        with Database(paths.database_path()) as db:
            before = db.count_items()
            report = asyncio.run(_update(db, selected, sources, args))
            total = db.count_items()
        results = report.results
        print_report(results, datetime.now(UTC), sys.stdout)
        print(f"{total - before} new, {total} stored in {paths.database_path()}\n")
        print_steps(report.steps, sys.stdout)
    return int(all(r.status is FetchStatus.ERROR for r in results))


def cmd_process(args: argparse.Namespace, sources: Sequence[SourceConfig]) -> int:
    with Database(paths.database_path()) as db:
        steps = asyncio.run(_update(db, [], sources, args)).steps
        print_steps(steps, sys.stdout)
        print(f"{db.count_items()} items processed.")
    return int(any(not step.ok for step in steps))


def cmd_top(args: argparse.Namespace, _sources: Sequence[SourceConfig]) -> int:
    now = datetime.now(UTC)
    since = now - timedelta(days=args.days) if args.days else None
    with Database(paths.database_path()) as db:
        facts = CveStore(db).facts()
        stories = db.top_stories(limit=args.limit, levels=args.level or (), since=since)
    for row in stories:
        when = datetime.fromtimestamp(row["sort_date"], UTC)
        print(
            f"{row['score']:>5.1f} {row['level'].upper():<8} {age(when, now):>4}  "
            f"{(row['title_en'] or row['title'])[:110]}"
        )
        cves = [facts.get(c) or CveFacts(id=c) for c in row["cve_ids"].split()]
        badges = [ItemType(row["item_type"]).label, row["source_id"], *_badges(cves)]
        if row["others"]:
            badges.append(f"+{row['others']} related")
        if row["title_en"]:
            badges.append(_translated_from(row))
        badges.append(f"show {row['id'][:SHORT_ID]}")
        print(f"{'':>21}{' | '.join(badges)}")
        if args.why:
            for factor in json.loads(row["score_details"]):
                print(f"{'':>21}{factor['points']:>+6.1f} {factor['name']}: {factor['detail']}")
    if not stories:
        print("Nothing to show. Run 'python -m cyberwatch fetch' first.")
    return 0


def _translated_from(row: sqlite3.Row) -> str:
    return f"translated from {LANGUAGE_NAMES.get(row['language'], row['language'])}"


def cmd_show(args: argparse.Namespace, sources: Sequence[SourceConfig]) -> int:
    with Database(paths.database_path()) as db:
        found = db.find_items(args.id.lower())
        if len(found) != 1:
            reason = "is ambiguous, add more characters" if found else "was not found"
            print(f"The item {args.id} {reason}.", file=sys.stderr)
            return 1

        async def open_item() -> OpenedItem:
            async with HttpFetcher(proxy=load_settings(db).proxy) as http:
                reader = Reader(
                    db,
                    sources,
                    articles=ArticleFetcher(http),
                    translator=ArgosTranslator(ModelStore(paths.models_dir()), _rules().glossary),
                )
                return await reader.open(found[0], translate_full=args.full)

        opened = asyncio.run(open_item())
    _print_item(opened.row, full=args.full, original=args.original)
    for problem in opened.problems:
        print(f"\nNote: {problem}", file=sys.stderr)
    return 0


def _print_item(row: sqlite3.Row, *, full: bool, original: bool) -> None:
    translated = row["title_en"] is not None and not original
    print((row["title_en"] if translated else row["title"]) + "\n" + row["url"])
    when = datetime.fromtimestamp(row["sort_date"], UTC)
    facts = [f"{when:%Y-%m-%d %H:%M} UTC", row["source_id"]]
    if row["level"]:
        facts += [ItemType(row["item_type"]).label, f"{row['level'].upper()} {row['score']:.1f}"]
    if translated:
        facts.append(_translated_from(row))
    print(" | ".join(facts))
    if original:
        text = row["full_text"] or row["raw_summary"]
    elif full:
        text = row["full_text_en"] or row["full_text"] or row["summary_en"] or row["raw_summary"]
    else:
        text = row["digest"]
    print("\n" + (text or "(no text)"))


def cmd_models(args: argparse.Namespace, _sources: Sequence[SourceConfig]) -> int:
    store = ModelStore(paths.models_dir())
    if args.action == "remove":
        store.remove()
    elif args.action == "install":

        async def install() -> None:
            async with HttpFetcher() as http:
                await install_models(http, store, _Progress(0).step)

        try:
            asyncio.run(install())
        except (HttpError, ModelError, OSError) as exc:
            print(f"Not installed: {exc}", file=sys.stderr)
            return 1
    for info in MODELS.values():
        state = "installed" if store.path(info.language) else "not installed"
        print(f"{LANGUAGE_NAMES[info.language]:<8} {info.size / 1e6:>4.0f} MB  {state}")
    return 0


def _badges(cves: Sequence[CveFacts]) -> list[str]:
    """The worst CVE of an item, and what stands out among all of them."""
    if not cves:
        return []
    worst = max(cves, key=lambda c: c.cvss or 0)
    name = worst.id + (f" ({worst.cvss})" if worst.cvss else "")
    badges = [name + (f" and {len(cves) - 1} more" if len(cves) > 1 else "")]
    if any(c.in_kev for c in cves):
        badges.append("KEV")
    if epss := max(c.epss or 0 for c in cves):
        badges.append(f"EPSS {epss:.0%}")
    if any({"metasploit", "exploitdb"} & c.exploit_origins for c in cves):
        badges.append("EXPLOIT")
    return badges


def cmd_cve(args: argparse.Namespace, _sources: Sequence[SourceConfig]) -> int:
    cve_id = args.id.upper()
    with Database(paths.database_path()) as db:
        store = CveStore(db)
        row, refs, items = store.get(cve_id), store.exploits(cve_id), store.items(cve_id)
    if row is None and not refs and not items:
        print(f"{cve_id} is not in the database.", file=sys.stderr)
        return 1
    print(cve_id)
    if row is not None:
        _print_cve(row)
    for ref in refs:
        print(f"Exploit:   [{ref['origin']}] {ref['title']}\n           {ref['url']}")
    now = datetime.now(UTC)
    for item in items[:15]:
        when = datetime.fromtimestamp(item["sort_date"], UTC)
        print(f"Item:      {age(when, now):>4}  {item['source_id']}: {item['title'][:90]}")
    return 0


def _print_cve(row: sqlite3.Row) -> None:
    print(row["description"] or "(no description in NVD yet)")
    for version in ("3", "4"):
        if (score := row[f"cvss{version}_score"]) is not None:
            print(f"CVSS v{version}:   {score}  {row[f'cvss{version}_vector']}")
    if row["epss"] is not None:
        print(f"EPSS:      {row['epss']:.2%} (percentile {row['epss_percentile']:.0%})")
    if row["kev_added"] is not None:
        added = datetime.fromtimestamp(row["kev_added"], UTC).date()
        ransomware = ", used by ransomware" if row["kev_ransomware"] else ""
        print(f"CISA KEV:  added {added}{ransomware}")
    if row["ssvc_exploitation"]:
        print(f"CISA SSVC: exploitation {row['ssvc_exploitation']}")
    if cwes := json.loads(row["cwes"]):
        print(f"Weakness:  {', '.join(cwes)}")
    for vendor, product in json.loads(row["products"])[:8]:
        print(f"Affects:   {vendor} {product}")


def cmd_watchlist(args: argparse.Namespace, sources: Sequence[SourceConfig]) -> int:
    with Database(paths.database_path()) as db:
        terms: list[str] = db.get_setting(WATCHLIST_SETTING, [])
        if args.action != "list":
            given = {t.lower() for t in args.terms}
            terms = [t for t in terms if t.lower() not in given]
            if args.action == "add":
                terms += args.terms
            db.set_setting(WATCHLIST_SETTING, terms)
            Pipeline(db, _rules(), sources).rank()
    print("\n".join(terms) or "The watchlist is empty.")
    return 0


def cmd_sources(_args: argparse.Namespace, sources: Sequence[SourceConfig]) -> int:
    width = max(len(s.id) for s in sources)
    for s in sources:
        state = "on " if s.enabled else "OFF"
        print(
            f"{state} {s.id:<{width}} {s.country:<4} {s.language} {s.type:<4} "
            f"{s.category:<15} {s.name}"
        )
        if s.note:
            print(f"{'':<{width + 5}}{s.note}")
    enabled = sum(s.enabled for s in sources)
    print(f"\n{len(sources)} sources, {enabled} enabled.")
    print(f"Your own sources and overrides go in {paths.user_sources_path()}")
    return 0


def cmd_search(args: argparse.Namespace, _sources: Sequence[SourceConfig]) -> int:
    now = datetime.now(UTC)
    with Database(paths.database_path()) as db:
        rows = db.search(" ".join(args.text), args.limit)
    for row in rows:
        when = datetime.fromtimestamp(row["sort_date"], UTC)
        title = row["title_en"] or row["title"]
        print(f"{age(when, now):>6}  {row['id'][:SHORT_ID]}  {row['source_id']:<20} {title}")
        print(f"{'':>8}{row['url']}")
    print(f"{len(rows)} result(s).")
    return 0


def cmd_gui(_args: argparse.Namespace, sources: Sequence[SourceConfig]) -> int:
    from cyberwatch.app import run  # Qt is not needed by the other commands.

    return run(sources)


_NO_ENRICH_HELP = "skip everything that needs the network: CVE data, article pages, models"
_NO_TEXTS_HELP = "do not read, translate or summarize articles"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cyberwatch", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true", help="log to the console")
    parser.set_defaults(run=cmd_gui)
    commands = parser.add_subparsers(dest="command", metavar="command")
    gui = commands.add_parser("gui", help="open the window (the default)")
    gui.set_defaults(run=cmd_gui)

    fetch = commands.add_parser("fetch", help="fetch sources and report their health")
    fetch.add_argument("--dry-run", action="store_true", help="do not store anything")
    fetch.add_argument("--all", action="store_true", help="include disabled sources")
    fetch.add_argument(
        "--source", action="append", metavar="ID", help="only this source (repeatable)"
    )
    fetch.add_argument(
        "--country",
        action="append",
        type=str.upper,
        choices=[str(c) for c in Country],
        help="only this country (repeatable)",
    )
    fetch.add_argument("--no-enrich", action="store_true", help=_NO_ENRICH_HELP)
    fetch.add_argument("--no-texts", action="store_true", help=_NO_TEXTS_HELP)
    fetch.set_defaults(run=cmd_fetch)

    process = commands.add_parser(
        "process", help="analyze, enrich and score the stored items again"
    )
    process.add_argument("--no-enrich", action="store_true", help=_NO_ENRICH_HELP)
    process.add_argument("--no-texts", action="store_true", help=_NO_TEXTS_HELP)
    process.set_defaults(run=cmd_process)

    top = commands.add_parser("top", help="show the most critical stories")
    top.add_argument("--limit", type=int, default=20)
    top.add_argument("--days", type=float, help="only from the last DAYS days")
    top.add_argument(
        "--level", action="append", choices=[str(x) for x in Level], help="repeatable"
    )
    top.add_argument("--why", action="store_true", help="explain each score")
    top.set_defaults(run=cmd_top)

    show = commands.add_parser("show", help="read an item: its summary, or all of it")
    show.add_argument("id", help="as printed by 'top' and 'search'")
    show.add_argument("--full", action="store_true", help="the whole article, in English")
    show.add_argument("--original", action="store_true", help="the untranslated text")
    show.set_defaults(run=cmd_show)

    models = commands.add_parser("models", help="manage the offline translation models")
    models.add_argument("action", nargs="?", default="list", choices=["list", "install", "remove"])
    models.set_defaults(run=cmd_models)

    cve = commands.add_parser("cve", help="show everything known about a CVE")
    cve.add_argument("id")
    cve.set_defaults(run=cmd_cve)

    watchlist = commands.add_parser(
        "watchlist", help="vendors, products and keywords to prioritize"
    )
    watchlist.add_argument("action", choices=["list", "add", "remove"])
    watchlist.add_argument("terms", nargs="*")
    watchlist.set_defaults(run=cmd_watchlist)

    sources = commands.add_parser("sources", help="list the configured sources")
    sources.set_defaults(run=cmd_sources)

    search = commands.add_parser("search", help="search the stored items")
    search.add_argument("text", nargs="+")
    search.add_argument("--limit", type=int, default=20)
    search.set_defaults(run=cmd_search)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Headlines are multilingual; a legacy Windows code page must not crash us.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    setup_logging(paths.log_dir(), verbose=args.verbose)
    sources, problems = load_sources(paths.user_sources_path())
    for problem in problems:
        print(f"Configuration problem, ignored: {problem}", file=sys.stderr)
    try:
        return args.run(args, sources)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
