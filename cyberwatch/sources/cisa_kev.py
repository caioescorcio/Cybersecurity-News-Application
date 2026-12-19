"""Parser for CISA's Known Exploited Vulnerabilities catalog."""

from __future__ import annotations

import json

from cyberwatch.core.models import KevEntry
from cyberwatch.core.text import to_utc
from cyberwatch.sources.base import SourceError

CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


def parse_kev(content: bytes) -> list[KevEntry]:
    try:
        return [
            KevEntry(
                cve_id=entry["cveID"],
                added_at=to_utc(entry.get("dateAdded")),
                ransomware=entry.get("knownRansomwareCampaignUse") == "Known",
            )
            for entry in json.loads(content)["vulnerabilities"]
        ]
    except (ValueError, KeyError, TypeError) as exc:
        raise SourceError(f"unexpected KEV catalog: {exc!r}") from None
