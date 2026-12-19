"""Generic JSON API source, driven by a field mapping.

The ``json`` block of a source looks like this::

    json:
      items_path: vulnerabilities          # where the list is ("" = the root)
      fields:                              # templates over each element
        title: "{cveID}: {vulnerabilityName}"
        url: "https://nvd.nist.gov/vuln/detail/{cveID}"
        published: "{dateAdded}"
      tags: ["{cveID}"]
      url_replace: {"old": "new"}          # optional literal fixes

Placeholders are dotted paths (``cve.descriptions.0.value``), optionally
followed by ``|lower``. Missing values become empty strings. Values are taken
as plain text, not HTML: a CVE description may well contain ``<script>``.
"""

from __future__ import annotations

import json
import re
from typing import Any

from cyberwatch.core.models import RawItem
from cyberwatch.core.text import canonical_url, collapse, shorten, to_utc
from cyberwatch.sources.base import Source, SourceError

#: Titles may be built from a description, which can be very long.
MAX_TITLE_CHARS = 180

_PLACEHOLDER = re.compile(r"\{([\w.@-]+)(\|lower)?\}")


def lookup(data: Any, path: str) -> Any:
    """Follow a dotted path through dicts and lists. ``None`` if absent."""
    for key in filter(None, path.split(".")):
        if isinstance(data, dict):
            data = data.get(key)
        elif isinstance(data, list) and key.isdigit() and int(key) < len(data):
            data = data[int(key)]
        else:
            return None
    return data


def render(template: str, data: Any) -> str:
    """Fill a template's placeholders from ``data``."""

    def replace(match: re.Match[str]) -> str:
        value = lookup(data, match[1])
        text = "" if value is None or isinstance(value, dict | list) else str(value)
        return text.lower() if match[2] else text

    return _PLACEHOLDER.sub(replace, template)


class JsonSource(Source):
    """Maps the elements of a JSON list to items."""

    accept = "application/json, */*;q=0.5"

    def parse(self, content: bytes, url: str) -> list[RawItem]:
        try:
            document = json.loads(content)
        except ValueError as exc:
            raise SourceError(f"not valid JSON: {exc}") from None
        path = self.config.json.get("items_path", "")
        elements = lookup(document, path)
        if not isinstance(elements, list):
            raise SourceError(f"no list found at {path or 'the document root'!r}")
        items = (self._to_item(element, url) for element in elements)
        return [item for item in items if item]

    def _to_item(self, element: Any, base: str) -> RawItem | None:
        mapping = self.config.json
        values = {k: render(t, element) for k, t in mapping.get("fields", {}).items()}
        raw_url = values.get("url", "")
        for old, new in mapping.get("url_replace", {}).items():
            raw_url = raw_url.replace(old, new)
        link = canonical_url(raw_url, base) if raw_url else None
        title = shorten(collapse(values.get("title", "")), MAX_TITLE_CHARS)
        if not link or not title:
            return None
        return RawItem(
            title=title,
            url=link,
            guid=collapse(values.get("guid", "")),
            published_at=to_utc(
                values.get("published"), default_zone=self.config.timezone
            ),
            author=collapse(values.get("author", "")),
            summary=collapse(values.get("summary", "")),
            tags=[t for tag in mapping.get("tags", []) if (t := render(tag, element))],
        )
