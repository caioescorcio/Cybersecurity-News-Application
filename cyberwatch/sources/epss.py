"""Parser for the FIRST EPSS API."""

from __future__ import annotations

import json

from cyberwatch.core.models import EpssScore
from cyberwatch.sources.base import SourceError

API_URL = "https://api.first.org/data/v1/epss"
#: Longer lists come back empty, without an error.
MAX_IDS_PER_REQUEST = 100


def parse_epss(content: bytes) -> list[EpssScore]:
    try:
        return [
            EpssScore(
                cve_id=row["cve"],
                probability=float(row["epss"]),
                percentile=float(row["percentile"]),
            )
            for row in json.loads(content)["data"]
        ]
    except (ValueError, KeyError, TypeError) as exc:
        raise SourceError(f"unexpected EPSS response: {exc!r}") from None
