"""Finds the feeds that a web site announces."""

from __future__ import annotations

from dataclasses import dataclass

import feedparser
from selectolax.lexbor import LexborHTMLParser

from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.text import canonical_url, collapse

_FEED_TYPES = ("application/rss+xml", "application/atom+xml", "application/rdf+xml")


@dataclass(frozen=True, slots=True)
class Feed:
    url: str
    title: str


async def discover_feeds(http: HttpFetcher, url: str) -> list[Feed]:
    """The feeds of a page, or the address itself if it is one. Raises ``HttpError``."""
    response = await http.get(url, timeout=20)
    return find_feeds(response.content, response.url)


def find_feeds(content: bytes, url: str) -> list[Feed]:
    """Look for ``<link rel="alternate">`` in a page downloaded from ``url``."""
    document = feedparser.parse(content, sanitize_html=False, resolve_relative_uris=False)
    if document.get("version"):
        return [Feed(url, collapse(document.feed.get("title", "")))]
    page = LexborHTMLParser(content)
    title = page.css_first("title")
    site = collapse(title.text()) if title else ""
    feeds: dict[str, Feed] = {}
    for link in page.css("link[rel~=alternate][href]"):
        attributes = link.attributes
        if (attributes.get("type") or "").strip().lower() not in _FEED_TYPES:
            continue
        address = canonical_url(attributes["href"] or "", url)
        if address:
            # WordPress calls every one of them "Name of the site » Feed".
            name = collapse(attributes.get("title") or "").removesuffix(" » Feed") or site
            feeds.setdefault(address, Feed(address, name))
    return list(feeds.values())
