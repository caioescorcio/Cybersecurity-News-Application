"""Pure helpers for text, URLs and dates found in feeds."""

from __future__ import annotations

import hashlib
import html
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from time import struct_time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

from selectolax.lexbor import LexborHTMLParser

_WHITESPACE = re.compile(r"\s+")
_INLINE_TAG = re.compile(
    r"</?(?:a|b|i|u|em|strong|span|br|p|sup|sub|code|font|mark)(?:\s[^<>]*)?/?>", re.I
)
_BLOCK_TAG = re.compile(r"</p>|<(?:p|div|br|ul|ol|li)(?:\s[^<>]*)?/?>", re.I)
_PARAGRAPH_TAG = re.compile(
    r"<(?:/?(?:p|div|ul|ol|li|h[1-6]|pre|blockquote|table|tr|section|figure)|br)(?:\s[^<>]*)?/?>",
    re.I,
)
_FEED_FOOTER = re.compile(
    r"\s*(?:The post|Cet article|L.article|O post|O artigo|Der Beitrag|Der Artikel)\b.{0,400}?"
    r"(?:appeared first on|est apparu en premier sur|apareceu primeiro em|erschien zuerst auf)"
    r"[^\n]{0,100}$",
    re.I,
)
_TRACKING_PARAM = re.compile(
    r"^(?:utm_\w+|wt_mc|fbclid|gclid|mc_[ce]id|vs_(?:f|cat|type|p|k))$", re.I
)
_HAS_OFFSET = re.compile(
    r"(?:\d\s*Z|[+-]\d{2}:?\d{2}|\b(?:GMT|UTC?|[ECMP][SD]T))\s*$", re.I
)
_ZONE_NAMES = {
    "CET": "Europe/Berlin",
    "CEST": "Europe/Berlin",
    "MEZ": "Europe/Berlin",
    "MESZ": "Europe/Berlin",
    "BST": "Europe/London",
    "BRT": "America/Sao_Paulo",
}


def collapse(text: str) -> str:
    """Collapse runs of whitespace and trim."""
    return _WHITESPACE.sub(" ", text).strip()


def shorten(text: str, limit: int) -> str:
    """Cut ``text`` at a word boundary so that it fits in ``limit`` characters."""
    if len(text) <= limit:
        return text
    head = text[: limit - 1]
    # Chinese has no spaces: only step back when a boundary is near.
    boundary = head.rfind(" ", limit * 3 // 4)
    return (head[:boundary] if boundary > 0 else head).rstrip() + "…"


def html_to_text(markup: str) -> str:
    """Return the readable text of an HTML fragment, even if escaped twice."""
    text = _strip_markup(markup)
    return _strip_markup(text) if _BLOCK_TAG.search(text) else text


def html_to_paragraphs(markup: str) -> str:
    """Like :func:`html_to_text`, with one line per paragraph, heading or list item."""
    if "<" not in markup:
        return html_to_text(markup)
    # A private-use character survives parsing, unlike a line break.
    marked = _PARAGRAPH_TAG.sub(lambda m: f"\ue000{m[0]}", markup)
    lines = (collapse(line) for line in html_to_text(marked).split("\ue000"))
    return "\n".join(line for line in lines if line)


def strip_feed_footer(text: str) -> str:
    """Remove the "appeared first on" line that WordPress adds to every entry."""
    return _FEED_FOOTER.sub("", text).rstrip()


def _strip_markup(markup: str) -> str:
    if "<" not in markup:
        return collapse(html.unescape(markup))
    tree = LexborHTMLParser(markup)
    tree.strip_tags(["script", "style", "noscript"])
    body = tree.body
    return collapse(body.text(separator=" ")) if body else ""


def clean_title(title: str) -> str:
    """Clean a headline, keeping things like ``<script>`` that are its subject."""
    return collapse(html.unescape(_INLINE_TAG.sub("", html.unescape(title))))


def canonical_url(url: str, base: str = "") -> str | None:
    """Return an absolute, tracking-free http(s) URL, or ``None`` if unusable.

    Links come from third parties and are later opened in a browser, so any
    other scheme (``javascript:``, ``file:``...) is rejected.
    """
    try:
        parts = urlsplit(urljoin(base, url.strip()))
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port and port != {"http": 80, "https": 443}[scheme]:
        netloc += f":{port}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        kept = [(k, v) for k, v in pairs if not _TRACKING_PARAM.match(k)]
        # Re-encode only when something was removed: servers can be picky.
        if len(kept) != len(pairs):
            query = urlencode(kept)
    # Fragments are noise, except for "#/route" style single-page apps.
    fragment = parts.fragment if parts.fragment.startswith(("/", "!")) else ""
    return urlunsplit((scheme, netloc, parts.path or "/", query, fragment))


def item_id(url: str, discriminator: str = "") -> str:
    """Stable identifier of an item, insensitive to scheme and trailing slash."""
    key = url.split("://", 1)[-1].rstrip("/")
    if discriminator:
        key += "\n" + discriminator
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def to_utc(
    raw: str | None, parsed: struct_time | None = None, default_zone: str = "UTC"
) -> datetime | None:
    """Convert a feed date to an aware UTC datetime.

    ``parsed`` is feedparser's interpretation. It silently reads dates without
    a known offset as UTC, so in that case the wall-clock time is
    re-interpreted in the named zone (``CET``...) or in ``default_zone``.
    """
    raw = (raw or "").strip()
    if parsed is not None:
        moment = datetime(*parsed[:6], tzinfo=UTC)
        if not raw or _HAS_OFFSET.search(raw):
            return moment
        moment = moment.replace(tzinfo=None)
    elif raw:
        try:
            moment = datetime.fromisoformat(raw)
        except ValueError:
            try:
                moment = parsedate_to_datetime(raw)
            except ValueError:
                return None
    else:
        return None
    if moment.tzinfo is None:
        last_word = raw.split()[-1].upper()
        moment = moment.replace(tzinfo=ZoneInfo(_ZONE_NAMES.get(last_word, default_zone)))
    return moment.astimezone(UTC)
