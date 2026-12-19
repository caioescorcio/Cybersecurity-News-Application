"""Plain data types shared by every layer. No I/O happens here."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class SourceType(StrEnum):
    RSS = "rss"
    ATOM = "atom"
    HTML = "html"
    JSON = "json"


class Country(StrEnum):
    FR = "FR"
    DE = "DE"
    UK = "UK"
    US = "US"
    BR = "BR"
    CN = "CN"
    CA = "CA"
    INTL = "INTL"


LANGUAGE_NAMES = {
    "fr": "French", "de": "German", "zh": "Chinese", "pt": "Portuguese", "en": "English",
    "es": "Spanish", "it": "Italian", "nl": "Dutch", "ru": "Russian", "ja": "Japanese",
    "ko": "Korean",
}  # fmt: skip


class Category(StrEnum):
    GOV_CERT = "gov-cert"
    VENDOR_ADVISORY = "vendor-advisory"
    NEWS = "news"
    EXPLOIT = "exploit"
    VULN_DB = "vuln-db"
    THREAT_INTEL = "threat-intel"
    BLOG = "blog"


class ItemType(StrEnum):
    """What an item is about."""

    EXPLOITED = "exploited"
    RANSOMWARE = "ransomware"
    INCIDENT = "incident"
    DATA_BREACH = "data-breach"
    EXPLOIT = "exploit"
    APT = "apt"
    MALWARE = "malware"
    PHISHING = "phishing"
    VULNERABILITY = "vulnerability"
    ADVISORY = "advisory"
    POLICY = "policy"
    NEWS = "news"

    @property
    def label(self) -> str:
        return _ITEM_TYPE_LABELS[self]


_ITEM_TYPE_LABELS = {
    ItemType.EXPLOITED: "Actively exploited",
    ItemType.RANSOMWARE: "Ransomware",
    ItemType.INCIDENT: "Cyberattack/Incident",
    ItemType.DATA_BREACH: "Data breach",
    ItemType.EXPLOIT: "Exploit/PoC",
    ItemType.APT: "APT/Nation-state",
    ItemType.MALWARE: "Malware analysis",
    ItemType.PHISHING: "Phishing/Scam",
    ItemType.VULNERABILITY: "CVE/Vulnerability",
    ItemType.ADVISORY: "Advisory/Patch",
    ItemType.POLICY: "Policy/Regulation",
    ItemType.NEWS: "General news",
}


class Level(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Identity(StrEnum):
    """What makes an entry of a feed unique.

    Almost always its URL. Some feeds give every entry the same link, so they
    need the GUID or the title instead.
    """

    URL = "url"
    GUID = "guid"
    TITLE = "title"


class Purpose(StrEnum):
    """``items`` sources feed the news list; ``enrichment`` ones only add CVE data."""

    ITEMS = "items"
    ENRICHMENT = "enrichment"


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceConfig:
    """One entry of ``sources.yaml``."""

    id: str
    name: str
    url: str
    type: SourceType
    country: Country
    language: str
    category: Category
    trust_level: int
    enabled: bool = True
    refresh_minutes: int = 60
    timeout_seconds: float = 15.0
    max_items: int = 200
    #: IANA zone applied to dates that carry no usable UTC offset.
    timezone: str = "UTC"
    identity: Identity = Identity.URL
    purpose: Purpose = Purpose.ITEMS
    #: For sources whose items are all alike. Skips keyword classification.
    item_type: ItemType | None = None
    #: Whether the page of an item may be fetched to read the whole article.
    full_text: bool = True
    #: Regex; entries whose URL, title and summary all fail to match are dropped.
    include_pattern: str | None = None
    #: Why a source is disabled or configured unusually. Shown to the user.
    note: str = ""
    #: CSS selectors, for ``type: html``.
    selectors: dict[str, str] = field(default_factory=dict)
    #: Field mapping, for ``type: json``.
    json: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True, kw_only=True)
class RawItem:
    """An entry as parsed from a source, before normalization. All text is plain."""

    title: str
    url: str
    guid: str = ""
    published_at: datetime | None = None
    author: str = ""
    summary: str = ""
    content: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass(slots=True, kw_only=True)
class Item:
    """A normalized entry, ready to be stored."""

    id: str
    source_id: str
    url: str
    title: str
    country: Country
    language: str
    fetched_at: datetime
    published_at: datetime | None = None
    author: str = ""
    raw_summary: str = ""
    full_text: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True, kw_only=True)
class Analysis:
    """What the text of an item reveals, before any CVE data is looked up."""

    item_type: ItemType
    #: Detected language, if it was checked.
    language: str | None = None
    #: CVEs the item is about: those in its title, tags or URL, else in its summary.
    primary_cves: tuple[str, ...] = ()
    #: CVEs that appear anywhere else.
    mentioned_cves: tuple[str, ...] = ()
    #: (kind, value) pairs, such as ("vendor", "Cisco").
    entities: frozenset[tuple[str, str]] = frozenset()
    #: The text says the vulnerability is being exploited.
    says_exploited: bool = False
    #: The text says exploit code is public.
    says_public_exploit: bool = False
    #: Severity given by the source: a CVSS score, or a level such as "high".
    stated_cvss: float | None = None
    stated_level: str | None = None
    #: A government CERT used its highest publication type.
    official_alert: bool = False


@dataclass(slots=True, kw_only=True)
class CveRecord:
    """A CVE as described by NVD."""

    id: str
    description: str = ""
    published_at: datetime | None = None
    modified_at: datetime | None = None
    cvss3_score: float | None = None
    cvss3_vector: str | None = None
    cvss4_score: float | None = None
    cvss4_vector: str | None = None
    cwes: list[str] = field(default_factory=list)
    #: (vendor, product) pairs.
    products: list[tuple[str, str]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    has_patch: bool = False
    has_exploit_reference: bool = False
    #: CISA's SSVC assessment: "none", "poc" or "active".
    ssvc_exploitation: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class KevEntry:
    """An entry of CISA's Known Exploited Vulnerabilities catalog."""

    cve_id: str
    added_at: datetime | None
    ransomware: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class EpssScore:
    cve_id: str
    probability: float
    percentile: float


@dataclass(frozen=True, slots=True, kw_only=True)
class ExploitRef:
    """A pointer to public exploit information. Never the exploit itself."""

    cve_id: str
    ref: str
    title: str
    url: str
    published_at: datetime | None = None
    verified: bool = False


class FetchStatus(StrEnum):
    OK = "ok"
    #: Server answered 304: nothing changed since the last successful fetch.
    NOT_MODIFIED = "not-modified"
    #: A valid document without entries. Suspicious, but not an error.
    EMPTY = "empty"
    ERROR = "error"


@dataclass(frozen=True, slots=True, kw_only=True)
class CacheValidators:
    """HTTP validators from the previous successful fetch.

    ``fingerprint`` ties them to the exact request and source settings, so that
    editing a source can never be masked by a 304.
    """

    fingerprint: str
    etag: str | None = None
    last_modified: str | None = None


@dataclass(slots=True, kw_only=True)
class FetchResult:
    """Outcome of fetching one source. Failures are data, never exceptions."""

    source: SourceConfig
    status: FetchStatus
    started_at: datetime
    duration_seconds: float = 0.0
    items: list[RawItem] = field(default_factory=list)
    #: Entries in the document before filtering and truncation.
    total_entries: int = 0
    http_status: int | None = None
    error: str = ""
    warnings: list[str] = field(default_factory=list)
    validators: CacheValidators | None = None

    @property
    def newest(self) -> datetime | None:
        """Publication date of the most recent entry, if any is dated."""
        return max((i.published_at for i in self.items if i.published_at), default=None)
