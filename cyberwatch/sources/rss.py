"""Generic RSS, RDF and Atom source."""

from __future__ import annotations

from datetime import datetime

import feedparser

from cyberwatch.core.models import RawItem
from cyberwatch.core.text import (
    canonical_url,
    clean_title,
    collapse,
    html_to_paragraphs,
    html_to_text,
    strip_feed_footer,
    to_utc,
)
from cyberwatch.sources.base import Source, SourceError

#: Enough for any article; protects the database from pathological feeds.
MAX_CONTENT_CHARS = 200_000


class FeedSource(Source):
    """Parses any syndication format that ``feedparser`` understands."""

    accept = (
        "application/atom+xml, application/rss+xml, application/xml;q=0.9, "
        "text/xml;q=0.9, */*;q=0.5"
    )

    def parse(self, content: bytes, url: str) -> list[RawItem]:
        # Everything is converted to plain text below, so feedparser's HTML
        # sanitizer would only destroy titles such as "XSS via <script>".
        feed = feedparser.parse(content, sanitize_html=False, resolve_relative_uris=False)
        if not feed.entries and not feed.get("version"):
            raise SourceError(_explain(content))
        items = (self._to_item(entry, url) for entry in feed.entries)
        return [item for item in items if item]

    def _to_item(self, entry: feedparser.FeedParserDict, base: str) -> RawItem | None:
        guid = collapse(entry.get("id", ""))
        # A GUID stands in for a missing link only if it is a URL itself.
        raw_link = entry.get("link") or (guid if guid.startswith("http") else "")
        link = canonical_url(raw_link, base) if raw_link else None
        title = clean_title(entry.get("title", ""))
        if not link or not title:
            return None
        bodies = [c.get("value", "") for c in entry.get("content", [])]
        content = html_to_paragraphs(max(bodies, key=len, default=""))
        summary = html_to_text(entry.get("summary", ""))
        return RawItem(
            title=title,
            url=link,
            guid=guid,
            published_at=self._date(entry),
            author=collapse(entry.get("author", "")),
            summary=strip_feed_footer(summary)[:MAX_CONTENT_CHARS],
            content=strip_feed_footer(content)[:MAX_CONTENT_CHARS],
            tags=[t for tag in entry.get("tags", []) if (t := collapse(tag.term or ""))],
        )

    def _date(self, entry: feedparser.FeedParserDict) -> datetime | None:
        for kind in ("published", "updated"):
            if kind in entry:
                moment = to_utc(
                    entry[kind], entry.get(f"{kind}_parsed"), self.config.timezone
                )
                if moment:
                    return moment
        return None


def _explain(content: bytes) -> str:
    head = content[:2000].lstrip().lower()
    if not head:
        return "empty response"
    if b"<html" in head or head.startswith(b"<!doctype html"):
        return "got a web page instead of a feed (bot protection, or the feed moved)"
    return "not a valid RSS or Atom document"
