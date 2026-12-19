"""Source plugins, selected by the ``type`` field of ``sources.yaml``."""

from cyberwatch.core.models import SourceConfig, SourceType
from cyberwatch.sources.base import Source, SourceError
from cyberwatch.sources.html import HtmlSource
from cyberwatch.sources.json_api import JsonSource
from cyberwatch.sources.rss import FeedSource

__all__ = ["Source", "SourceError", "create_source"]

_TYPES: dict[SourceType, type[Source]] = {
    SourceType.RSS: FeedSource,
    SourceType.ATOM: FeedSource,
    SourceType.JSON: JsonSource,
    SourceType.HTML: HtmlSource,
}


def create_source(config: SourceConfig) -> Source:
    """Instantiate the plugin for ``config``."""
    return _TYPES[config.type](config)
