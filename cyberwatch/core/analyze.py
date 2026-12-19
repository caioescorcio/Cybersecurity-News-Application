"""Reads items: their type, CVEs, entities, and what they claim.

Everything here is derived from the text alone, with rules from
``item_types.yaml`` and ``entities.yaml``. No I/O.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from cyberwatch.core.models import Analysis, Category, ItemType, SourceConfig
from cyberwatch.core.rules import Rules, RulesError

# No \b: Chinese characters count as word characters, and names are often
# glued to them. Only Latin letters and digits delimit a name.
_START, _END = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"

#: Feeds sometimes use typographic hyphens.
_HYPHEN = r"[-\u2010-\u2015\u2212]"
_CVE = re.compile(rf"{_START}CVE{_HYPHEN}((?:19|20)\d{{2}}){_HYPHEN}(\d{{4,7}})(?!\d)", re.I)

_CVSS = re.compile(r"CVSS(?:\s?v?[234](?:\.\d)?)?[\s:]*(?:base\s)?(?:score)?(?:\s(?:of|is))?[\s:]*\(?(10(?:\.0)?|\d\.\d)", re.I)
_LEVEL_WORDS = {
    "critical": "critical", "kritisch": "critical", "critique": "critical",
    "high": "high", "hoch": "high", "important": "high",
    "medium": "medium", "mittel": "medium", "moderate": "medium",
    "low": "low", "niedrig": "low",
}  # fmt: skip
#: Where sources that grade their advisories put the grade: "[hoch]",
#: "(Severity: HIGH)", "RHSA-2026:1: Important:".
_STATED_LEVEL = re.compile(
    rf"\[({'|'.join(_LEVEL_WORDS)})\]|severity:\s*({'|'.join(_LEVEL_WORDS)})\b", re.I
)

#: Makes a country's adjective describe the attacker and not the victim.
_ATTACKER = (
    r"(?:[- ](?:linked|nexus|aligned|backed|based|speaking|sponsored|state|government-backed|"
    r"government-linked|hack\w*|cyber ?criminals?|cyber ?spies|spies|spy|threat|actors?|"
    r"apt\w*|operatives|intelligence|malware|ransomware|national|man|nationals|pirat\w*|angreifer))"
)
_ATTACK_TYPES = {
    ItemType.RANSOMWARE, ItemType.INCIDENT, ItemType.DATA_BREACH,
    ItemType.APT, ItemType.MALWARE, ItemType.PHISHING,
}  # fmt: skip
#: A claim of exploitation turns these into "actively exploited" items...
_FLAW_TYPES = {ItemType.VULNERABILITY, ItemType.ADVISORY}
#: ...and these too, if it is made in the title. So does it for any other type
#: when the title also names the flaw.
_UPGRADABLE = {ItemType.EXPLOIT, ItemType.INCIDENT, ItemType.NEWS}
_ADVISORY_SOURCES = {Category.GOV_CERT, Category.VENDOR_ADVISORY}

#: Beyond this, the body adds noise rather than subjects.
LEAD_CHARS = 1500


def extract_cves(text: str) -> list[str]:
    """CVE ids in order of appearance, normalized and without repeats."""
    limit = datetime.now(UTC).year + 1
    found = (f"CVE-{m[1]}-{m[2]}" for m in _CVE.finditer(text) if 1999 <= int(m[1]) <= limit)
    return list(dict.fromkeys(found))


def _compile(patterns: Iterable[str], where: str, flags: int = re.I) -> re.Pattern[str]:
    patterns = list(patterns)
    try:
        for pattern in patterns:
            re.compile(pattern, flags)
        return re.compile("|".join(f"(?:{p})" for p in patterns) or r"(?!)", flags)
    except (re.error, TypeError) as exc:
        raise RulesError(f"{where}: invalid pattern: {exc}") from exc


class Dictionary:
    """Finds the canonical names of one kind of entity in a text."""

    def __init__(self, kind: str, entries: dict[str, list[str]], suffix: str = "") -> None:
        self._patterns: list[tuple[str, re.Pattern[str]]] = []
        self._names: dict[str, str] = {}
        everything: list[str] = []
        for name, aliases in entries.items():
            aliases = [str(a) for a in aliases or []]
            if aliases[:1] == ["!"]:
                aliases = aliases[1:]
            else:
                aliases = [re.escape(str(name)), *aliases]
            # (?-i:) switches case sensitivity back on for "=" aliases.
            parts = [f"(?-i:{re.escape(a[1:])})" if a[:1] == "=" else a for a in aliases]
            _compile(parts, f"{kind}: {name}")  # Each on its own, to catch "[" and the like.
            body = f"{_START}(?:{'|'.join(parts)}){_END}{suffix}"
            self._patterns.append((str(name), _compile([body], f"{kind}: {name}")))
            everything.append(body)
            for alias in (str(name), *aliases):
                self._names.setdefault(alias.lstrip("=").replace("\\", "").lower(), str(name))
        # One combined test rules out most texts at once.
        self._any = _compile(everything, kind)

    def find(self, text: str) -> set[str]:
        if not self._any.search(text):
            return set()
        return {name for name, pattern in self._patterns if pattern.search(text)}

    def canonical(self, name: str) -> str | None:
        """The canonical form of a name that is exactly an alias."""
        return self._names.get(name.lower())


class Analyzer:
    """Applies a set of rules to items."""

    def __init__(self, rules: Rules) -> None:
        types = rules.item_types["types"]
        self._types: list[tuple[ItemType, re.Pattern[str]]] = [
            (ItemType(name), _compile(patterns, name)) for name, patterns in types.items()
        ]
        self._exploited = _compile(rules.item_types["exploited"], "exploited")
        self._not_exploited = _compile(rules.item_types["not_exploited"], "not_exploited")
        self._public_exploit = _compile(rules.item_types["public_exploit"], "public_exploit")

        entities = dict(rules.entities)
        self._weakness_by_cwe = {
            f"CWE-{number}": name
            for name, numbers in entities.pop("cwe", {}).items()
            for number in numbers
        }
        countries = entities.pop("target-country", {})
        self._countries = Dictionary("target-country", countries, suffix=f"(?!{_ATTACKER})")
        self._dictionaries = {
            kind: Dictionary(kind, entries) for kind, entries in entities.items()
        }

    def analyze(
        self,
        *,
        title: str,
        summary: str,
        body: str = "",
        tags: Sequence[str] = (),
        url: str = "",
        source: SourceConfig | None = None,
    ) -> Analysis:
        """Analyze one item. ``source`` is ``None`` if it no longer exists."""
        category = source.category if source else Category.NEWS
        lead = (summary or body)[:LEAD_CHARS]
        subject = f"{title}\n{lead}"

        # When the headline names a CVE, others in the text are only context, as
        # in "incomplete fix for CVE-...".
        headline = "\n".join((title, " ".join(tags), url))
        primary = extract_cves(headline) or extract_cves(lead)
        if not primary and category in _ADVISORY_SOURCES:
            primary = extract_cves(body)  # An advisory is about all that it lists.
        mentioned = [c for c in extract_cves(f"{summary}\n{body}") if c not in primary]

        item_type, says_exploited = self._classify(title, lead, source)
        entities = {
            (kind, name)
            for kind, dictionary in self._dictionaries.items()
            for name in dictionary.find(subject)
        }
        if item_type in _ATTACK_TYPES:
            entities |= {("target-country", c) for c in self._countries.find(subject)}

        score = _CVSS.search(subject)
        level = _stated_level(title, tags)
        return Analysis(
            item_type=item_type,
            primary_cves=tuple(primary),
            mentioned_cves=tuple(mentioned),
            entities=frozenset(entities),
            says_exploited=says_exploited,
            says_public_exploit=bool(self._public_exploit.search(subject)),
            stated_cvss=float(score[1]) if score else None,
            stated_level=level,
            official_alert=category is Category.GOV_CERT and "/alerte/" in url,
        )

    def _classify(
        self, title: str, lead: str, source: SourceConfig | None
    ) -> tuple[ItemType, bool]:
        in_title = self._claims_exploitation(title)
        in_lead = self._claims_exploitation(lead)
        fixed = source.item_type if source else None
        if fixed:
            upgrade = (in_title or in_lead) and fixed in _FLAW_TYPES
            return (ItemType.EXPLOITED if upgrade else fixed), in_title or in_lead

        scores = {
            name: 3 * bool(pattern.search(title)) + bool(pattern.search(lead))
            for name, pattern in self._types
        }
        best = max(scores, key=scores.__getitem__)
        category = source.category if source else None
        if scores[best] == 0 and category is not Category.VENDOR_ADVISORY:
            best = ItemType.NEWS
        elif category in _ADVISORY_SOURCES and (
            scores[best] < 3 or best is ItemType.VULNERABILITY
        ):
            # What CERTs and vendors write about vulnerabilities is advisories.
            best = ItemType.ADVISORY

        # "Under attack" is only about exploitation if there is a flaw involved.
        about_flaws = scores.get(ItemType.VULNERABILITY, 0)
        claim = (in_title or in_lead) and about_flaws > 0
        if claim and (
            best in _FLAW_TYPES
            or (in_title and (best in _UPGRADABLE or about_flaws >= 3))
        ):
            best = ItemType.EXPLOITED
        return best, claim

    def _claims_exploitation(self, text: str) -> bool:
        if not self._exploited.search(text):
            return False
        return bool(self._exploited.search(self._not_exploited.sub(" ", text)))

    def weaknesses(self, cwes: Iterable[str]) -> set[str]:
        """Weakness classes of a list of CWE ids."""
        return {self._weakness_by_cwe[c] for c in cwes if c in self._weakness_by_cwe}

    def vendor(self, name: str) -> str:
        """Normalize a vendor name coming from NVD, such as ``paloaltonetworks``."""
        name = name.replace("_", " ").strip()
        known = self._dictionaries.get("vendor")
        match = known.canonical(name) if known else None
        if match:
            return match
        return name.title() if name.islower() else name


def _stated_level(title: str, tags: Sequence[str]) -> str | None:
    if match := _STATED_LEVEL.search(title):
        return _LEVEL_WORDS[(match[1] or match[2]).lower()]
    for tag in tags:
        if level := _LEVEL_WORDS.get(tag.lower()):
            return level
    return None
