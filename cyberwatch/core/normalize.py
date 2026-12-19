"""Turns a source's raw entries into storable items."""

from __future__ import annotations

from datetime import datetime, timedelta

from cyberwatch.core.models import Identity, Item, RawItem, SourceConfig
from cyberwatch.core.text import item_id, shorten

#: Feeds sometimes carry a date far in the future, which would pin the entry
#: to the top of the list. Beyond this tolerance the date is discarded.
FUTURE_TOLERANCE = timedelta(days=1)

#: Some feeds put the whole article in the summary. Beyond this length it is
#: kept as the full text, and only its beginning as the summary.
MAX_SUMMARY_CHARS = 1500


def discriminator(raw: RawItem, identity: Identity) -> str:
    """Text that tells apart entries sharing the same URL."""
    match identity:
        case Identity.GUID:
            return raw.guid or raw.title
        case Identity.TITLE:
            return raw.title
        case _:
            return ""


def raw_item_id(raw: RawItem, source: SourceConfig) -> str:
    return item_id(raw.url, discriminator(raw, source.identity))


def normalize(raw: RawItem, source: SourceConfig, now: datetime) -> Item:
    """Build the item for ``raw``, fetched from ``source`` at ``now``."""
    published = raw.published_at
    if published and published > now + FUTURE_TOLERANCE:
        published = None
    full_text = raw.content
    if len(raw.summary) > max(MAX_SUMMARY_CHARS, len(full_text)):
        full_text = raw.summary
    return Item(
        id=raw_item_id(raw, source),
        source_id=source.id,
        url=raw.url,
        title=raw.title,
        country=source.country,
        language=source.language,
        fetched_at=now,
        published_at=published,
        author=raw.author,
        raw_summary=shorten(raw.summary, MAX_SUMMARY_CHARS),
        full_text=full_text,
        tags=raw.tags,
    )
