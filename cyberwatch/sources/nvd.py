"""Parser for the NVD CVE API 2.0."""

from __future__ import annotations

import json
import re
from typing import Any

from cyberwatch.core.models import CveRecord
from cyberwatch.core.text import canonical_url, collapse, to_utc
from cyberwatch.sources.base import SourceError

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
#: Enforced by the API.
MAX_IDS_PER_REQUEST = 100
MAX_RESULTS_PER_PAGE = 2000

#: A few CVEs list hundreds of products; the first ones tell enough.
MAX_PRODUCTS = 40
MAX_REFERENCES = 40

_CPE_SEPARATOR = re.compile(r"(?<!\\):")


def parse_nvd(content: bytes) -> tuple[list[CveRecord], int]:
    """Parse a response into its CVEs and the total number of results."""
    try:
        document = json.loads(content)
        entries = document["vulnerabilities"]
        total = int(document["totalResults"])
    except (ValueError, KeyError, TypeError) as exc:
        raise SourceError(f"unexpected NVD response: {exc!r}") from None
    return [_record(entry["cve"]) for entry in entries], total


def _record(cve: dict[str, Any]) -> CveRecord:
    rejected = cve.get("vulnStatus") == "Rejected"
    metrics = {} if rejected else cve.get("metrics", {})
    origin = cve.get("sourceIdentifier", "")
    score3, vector3 = _cvss(metrics, ("cvssMetricV31", "cvssMetricV30"), origin)
    score4, vector4 = _cvss(metrics, ("cvssMetricV40",), origin)
    references = cve.get("references", [])
    tags = {tag for ref in references for tag in ref.get("tags", [])}
    return CveRecord(
        id=cve["id"],
        description=collapse(
            next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        ),
        published_at=to_utc(cve.get("published")),
        modified_at=to_utc(cve.get("lastModified")),
        cvss3_score=score3,
        cvss3_vector=vector3,
        cvss4_score=score4,
        cvss4_vector=vector4,
        cwes=_cwes(cve),
        products=_products(cve),
        references=[
            {"url": url, "tags": ref.get("tags", [])}
            for ref in references[:MAX_REFERENCES]
            if (url := canonical_url(ref.get("url", "")))
        ],
        has_patch="Patch" in tags,
        has_exploit_reference="Exploit" in tags,
        ssvc_exploitation=_ssvc(metrics),
    )


def _cvss(
    metrics: dict[str, Any], names: tuple[str, ...], origin: str
) -> tuple[float | None, str | None]:
    """Pick NVD's own assessment, else the one of whoever assigned the CVE."""
    for name in names:
        candidates = [m for m in metrics.get(name, []) if "cvssData" in m]
        if candidates:
            best = min(
                candidates, key=lambda m: (m.get("type") != "Primary", m.get("source") != origin)
            )
            data = best["cvssData"]
            return data.get("baseScore"), data.get("vectorString")
    return None, None


def _cwes(cve: dict[str, Any]) -> list[str]:
    values = (
        d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
    )
    return list(dict.fromkeys(v for v in values if re.fullmatch(r"CWE-\d+", v)))


def _products(cve: dict[str, Any]) -> list[tuple[str, str]]:
    """Affected products, from the CPE configuration or the vendor's statement."""
    pairs: list[tuple[str, str]] = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = _CPE_SEPARATOR.split(match.get("criteria", ""))
                if match.get("vulnerable") and len(parts) > 5:
                    pairs.append((_cpe_name(parts[3]), _cpe_name(parts[4])))
    if not pairs:
        for statement in cve.get("affected", []):
            for data in statement.get("affectedData", []):
                pair = (collapse(data.get("vendor", "")), collapse(data.get("product", "")))
                if pair[0].lower() not in ("", "n/a", "unknown"):
                    pairs.append(pair)
    return list(dict.fromkeys(pairs))[:MAX_PRODUCTS]


def _cpe_name(part: str) -> str:
    return part.replace("\\", "").replace("_", " ")


def _ssvc(metrics: dict[str, Any]) -> str | None:
    for name, entries in metrics.items():
        if name.startswith("ssvc"):
            for entry in entries:
                for option in entry.get("ssvcData", {}).get("options", []):
                    if value := option.get("exploitation"):
                        return str(value).lower()
    return None
