"""Generic scraper of pages with a list, for sites without a feed.

The ``selectors`` block of a source looks like this::

    selectors:
      item: article.entry            # each element of the list
      title: "a.url, .description"   # several matches are joined with ": "
      link: a.url                    # the first link of the item by default
      summary: .description          # optional
      date: .documentByLine          # optional
      date_format: "%d/%m/%Y %Hh%M"  # found anywhere in the text of ``date``

Only pages that robots.txt allows are fetched. Sites that keep automated
clients out in any other way are left alone.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from selectolax.lexbor import LexborHTMLParser, LexborNode

from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.models import CacheValidators, FetchResult, RawItem
from cyberwatch.core.robots import RobotsError, RobotsRules
from cyberwatch.core.text import canonical_url, collapse
from cyberwatch.sources.base import Source, SourceError

SELECTORS = ("item", "title", "link", "summary", "date")
_DIRECTIVES = {
    "%Y": r"\d{4}", "%y": r"\d{2}", "%m": r"\d{1,2}", "%d": r"\d{1,2}",
    "%H": r"\d{1,2}", "%M": r"\d{2}", "%S": r"\d{2}",
}  # fmt: skip


def check_selectors(selectors: Mapping[str, str]) -> None:
    """Raises ``ValueError`` if the block cannot work."""
    known = {*SELECTORS, "date_format"}
    if unknown := selectors.keys() - known:
        raise ValueError(f"unknown selector(s) {', '.join(sorted(unknown))}")
    if missing := {"item", "title"} - selectors.keys():
        raise ValueError(f"missing selector(s) {', '.join(sorted(missing))}")
    if ("date" in selectors) != ("date_format" in selectors):
        raise ValueError("'date' and 'date_format' go together")
    empty = LexborHTMLParser("<p></p>")
    for name in SELECTORS:
        if name in selectors:
            try:
                empty.css(selectors[name])
            except Exception as exc:  # The parser has no more specific type.
                raise ValueError(f"{name!r} is not a valid CSS selector: {exc}") from None
    if date_format := selectors.get("date_format"):
        _date_pattern(date_format)


def find_date(text: str, date_format: str, zone: str) -> datetime | None:
    """The first date of ``text`` written as ``date_format``, in UTC."""
    for match in _date_pattern(date_format).finditer(text):
        try:
            moment = datetime.strptime(match[0], date_format)
        except ValueError:
            continue  # Such as 99/99/2026.
        return moment.replace(tzinfo=ZoneInfo(zone)).astimezone(UTC)
    return None


def _date_pattern(date_format: str) -> re.Pattern[str]:
    parts = []
    for token in re.findall(r"%.|[^%]+|%$", date_format):
        if token.startswith("%"):
            if token not in _DIRECTIVES:
                raise ValueError(f"{token!r} is not supported in date_format")
            parts.append(_DIRECTIVES[token])
        else:
            parts.append(re.escape(token))
    return re.compile(rf"(?<!\d){''.join(parts)}(?!\d)")


class HtmlSource(Source):
    """Reads the entries of a list with CSS selectors."""

    accept = "text/html, application/xhtml+xml;q=0.9, */*;q=0.5"

    async def fetch(
        self, http: HttpFetcher, validators: CacheValidators | None = None
    ) -> FetchResult:
        self._robots = RobotsRules.of(http)
        return await super().fetch(http, validators)

    async def _before_request(self, url: str) -> None:
        try:
            await self._robots.require(url)
        except RobotsError as exc:
            raise SourceError(str(exc)) from None

    def parse(self, content: bytes, url: str) -> list[RawItem]:
        page = LexborHTMLParser(content)
        elements = page.css(self.config.selectors["item"])
        items = [item for element in elements if (item := self._to_item(element, url))]
        if not items:
            # An empty page and a redesigned one look the same: both need a look.
            raise SourceError("nothing was found in the page, its design may have changed")
        return items

    def _to_item(self, element: LexborNode, base: str) -> RawItem | None:
        selectors = self.config.selectors
        title = ": ".join(self._texts(element, "title"))
        link = element.css_first(selectors.get("link", "a[href]"))
        if link is None and element.tag == "a":
            link = element
        address = (link.attributes.get("href") or "") if link is not None else ""
        url = canonical_url(address, base) if address.strip() else None
        if not title or not url:
            return None
        published = None
        if "date" in selectors:
            text = " ".join(self._texts(element, "date"))
            published = find_date(text, selectors["date_format"], self.config.timezone)
        return RawItem(
            title=title,
            url=url,
            published_at=published,
            summary=" ".join(self._texts(element, "summary")),
        )

    def _texts(self, element: LexborNode, name: str) -> list[str]:
        """Text of each element that a selector matches, in the order of the page."""
        if not (selector := self.config.selectors.get(name)):
            return []
        texts = (collapse(node.text(separator=" ")) for node in element.css(selector))
        return [text for text in texts if text]
