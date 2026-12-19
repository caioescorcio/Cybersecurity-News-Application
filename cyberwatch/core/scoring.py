"""Explainable criticality score. Weights come from ``scoring.yaml``."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from cyberwatch.core.models import ItemType, Level
from cyberwatch.core.rules import Rules, RulesError

_SECTOR_TYPES = {ItemType.RANSOMWARE, ItemType.INCIDENT, ItemType.DATA_BREACH}


@dataclass(frozen=True, slots=True, kw_only=True)
class CveFacts:
    """What is known about one CVE, as far as scoring is concerned."""

    id: str
    cvss: float | None = None
    epss: float | None = None
    in_kev: bool = False
    kev_ransomware: bool = False
    ssvc_exploitation: str | None = None
    has_exploit_reference: bool = False
    #: Any of "metasploit", "exploitdb", "github".
    exploit_origins: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True, kw_only=True)
class ItemFacts:
    """Everything the score of an item depends on."""

    item_type: ItemType
    date: datetime
    trust_level: int = 3
    cves: Sequence[CveFacts] = ()
    #: The item mentions these CVEs, but is not about them.
    only_mentioned: bool = False
    stated_cvss: float | None = None
    stated_level: str | None = None
    says_exploited: bool = False
    says_public_exploit: bool = False
    official_alert: bool = False
    sectors: frozenset[str] = frozenset()
    #: Independent sites reporting the same thing, this one included.
    reporting_sites: int = 1
    watchlist_matches: Sequence[str] = ()


@dataclass(frozen=True, slots=True)
class Factor:
    """One line of the explanation of a score."""

    name: str
    points: float
    detail: str


@dataclass(slots=True)
class Score:
    value: float
    level: Level
    factors: list[Factor] = field(default_factory=list)


class Scorer:
    """Computes scores with a given set of weights."""

    def __init__(self, rules: Rules) -> None:
        self._w = rules.scoring
        try:
            # Exercise every weight now, so that a mistake surfaces on loading.
            sample = datetime(2026, 1, 1).astimezone()
            for item_type in ItemType:
                cve = CveFacts(id="CVE-2026-0001", cvss=9.8, epss=0.99, in_kev=True)
                facts = ItemFacts(
                    item_type=item_type,
                    date=sample - timedelta(days=30),
                    cves=[cve],
                    sectors=frozenset({"health"}),
                    reporting_sites=3,
                    watchlist_matches=["x"],
                    official_alert=True,
                    only_mentioned=True,
                )
                self.score(facts, sample)
            for key in ("ssvc_active", "wording"):
                float(self._w["exploitation"][key])
            origins = ("metasploit", "exploitdb", "nvd_reference", "ssvc_poc", "wording", "github")
            for key in origins:
                float(self._w["public_exploit"][key])
            for level in _STATED:
                float(self._w["severity"]["assumed_cvss"][level])
        except (KeyError, TypeError, ValueError, ZeroDivisionError) as exc:
            raise RulesError(f"scoring: missing or invalid weight: {exc!r}") from exc

    def score(self, facts: ItemFacts, now: datetime) -> Score:
        factors = [
            *self._impact(facts),
            *self._exploitation(facts),
            *self._weigh(facts, self._epss(facts)),
            *self._public_exploit(facts),
        ]
        if facts.official_alert:
            factors.append(
                Factor("Official alert", self._w["official_alert"], "issued by a government CERT")
            )
        trust = self._w["trust_per_level"] * facts.trust_level
        factors.append(Factor("Source trust", trust, f"level {facts.trust_level} of 5"))
        if facts.reporting_sites > 1:
            weights = self._w["corroboration"]
            points = weights["points_per_doubling"] * math.log2(facts.reporting_sites)
            factors.append(
                Factor(
                    "Corroboration",
                    min(points, weights["max"]),
                    f"reported by {facts.reporting_sites} sites",
                )
            )
        if facts.watchlist_matches:
            factors.append(
                Factor("Watchlist", self._w["watchlist"], ", ".join(facts.watchlist_matches))
            )
        factors += self._recency(facts, sum(f.points for f in factors), now)

        factors = [Factor(f.name, round(f.points, 1), f.detail) for f in factors]
        value = round(min(100.0, max(0.0, sum(f.points for f in factors))), 1)
        return Score(value, self.level(value), factors)

    def level(self, value: float) -> Level:
        for level in (Level.CRITICAL, Level.HIGH, Level.MEDIUM, Level.LOW):
            if value >= self._w["levels"][level.value]:
                return level
        return Level.INFO

    def _weigh(self, facts: ItemFacts, factors: list[Factor]) -> list[Factor]:
        """Reduce factors that come from CVEs the item only mentions."""
        if not facts.only_mentioned:
            return factors
        share = self._w["mentioned_share"]
        return [
            Factor(f.name, f.points * share, f"{f.detail} (only mentioned, counts {share:.0%})")
            for f in factors
        ]

    def _impact(self, facts: ItemFacts) -> list[Factor]:
        severity = self._severity(facts)
        points = self._w["type"][facts.item_type.value]
        detail = facts.item_type.label
        critical = facts.sectors & set(self._w["critical_sector"]["sectors"])
        if critical and facts.item_type in _SECTOR_TYPES:
            points += self._w["critical_sector"]["points"]
            detail += f", critical sector: {', '.join(sorted(critical))}"
        kind = Factor("Type", points, detail)
        if severity is None:
            return [kind]
        # The two overlap (a ransomware story is not worse for having a CVE),
        # so only a share of the smaller one is added.
        larger, smaller = sorted((severity, kind), key=lambda f: f.points, reverse=True)
        share = self._w["severity"]["secondary_share"]
        reduced = Factor(
            smaller.name, smaller.points * share, f"{smaller.detail} (counts {share:.0%})"
        )
        return [larger, reduced]

    def _severity(self, facts: ItemFacts) -> Factor | None:
        weights = self._w["severity"]
        scored = [c for c in facts.cves if c.cvss is not None]
        if scored:
            worst = max(scored, key=lambda c: c.cvss or 0)
            cvss, detail = worst.cvss or 0.0, f"CVSS {worst.cvss} ({worst.id})"
        elif facts.stated_cvss is not None:
            cvss, detail = facts.stated_cvss, f"CVSS {facts.stated_cvss} stated by the source"
        elif facts.stated_level:
            cvss = weights["assumed_cvss"][facts.stated_level]
            detail = f"rated {facts.stated_level} by the source"
        else:
            return None
        points = cvss * weights["points_per_cvss"]
        if cvss >= 9.0:
            points += weights["critical_bonus"]
        factor = Factor("Severity", points, detail)
        return self._weigh(facts, [factor])[0] if scored else factor

    def _exploitation(self, facts: ItemFacts) -> list[Factor]:
        weights = self._w["exploitation"]
        options: list[Factor] = []
        if facts.says_exploited:
            options.append(Factor("Exploitation", weights["wording"], "reported as exploited"))
        kev = [c for c in facts.cves if c.in_kev]
        active = [c for c in facts.cves if c.ssvc_exploitation == "active"]
        if kev:
            points, detail = weights["kev"], f"in CISA KEV ({_ids(kev)})"
            if any(c.kev_ransomware for c in kev):
                points += weights["ransomware_bonus"]
                detail += ", used by ransomware"
            options += self._weigh(facts, [Factor("Exploitation", points, detail)])
        elif active:
            detail = f"CISA SSVC: active ({_ids(active)})"
            factor = Factor("Exploitation", weights["ssvc_active"], detail)
            options += self._weigh(facts, [factor])
        return _strongest(options)

    def _epss(self, facts: ItemFacts) -> list[Factor]:
        best = max(facts.cves, key=lambda c: c.epss or 0, default=None)
        if best is None or not best.epss:
            return []
        reached = [s["points"] for s in self._w["epss"] if best.epss > s["above"]]
        if not reached:
            return []
        detail = f"{best.epss:.0%} chance of exploitation in 30 days ({best.id})"
        return [Factor("EPSS", max(reached), detail)]

    def _public_exploit(self, facts: ItemFacts) -> list[Factor]:
        weights = self._w["public_exploit"]
        origins = {origin for c in facts.cves for origin in c.exploit_origins}
        found = [(weights[o], _ORIGIN_LABELS[o]) for o in sorted(origins)]
        if any(c.has_exploit_reference for c in facts.cves):
            found.append((weights["nvd_reference"], "exploit reference in NVD"))
        if any(c.ssvc_exploitation == "poc" for c in facts.cves):
            found.append((weights["ssvc_poc"], "CISA SSVC: proof of concept"))
        options: list[Factor] = []
        if facts.says_public_exploit:
            options.append(Factor("Public exploit", weights["wording"], "reported as public"))
        if found:
            detail = ", ".join(label for _, label in sorted(found, reverse=True))
            best = max(points for points, _ in found)
            options += self._weigh(facts, [Factor("Public exploit", best, detail)])
        return _strongest(options)

    def _recency(self, facts: ItemFacts, subtotal: float, now: datetime) -> list[Factor]:
        weights = self._w["recency"]
        age_days = (now - facts.date) / timedelta(days=1)
        excess = age_days - weights["grace_days"]
        if excess <= 0:
            return []
        kept = max(weights["floor"], 0.5 ** (excess / weights["half_life_days"]))
        return [Factor("Age", -subtotal * (1 - kept), f"{age_days:.0f} days old")]


_STATED = ("critical", "high", "medium", "low")
_ORIGIN_LABELS = {
    "metasploit": "Metasploit module",
    "exploitdb": "Exploit-DB",
    "github": "GitHub repositories (unverified)",
}


def _strongest(options: list[Factor]) -> list[Factor]:
    """Of several ways to know the same thing, keep the best one."""
    return [max(options, key=lambda f: f.points)] if options else []


def _ids(cves: Sequence[CveFacts]) -> str:
    """Name up to three CVEs."""
    names = [c.id for c in cves[:3]]
    if len(cves) > 3:
        names.append(f"+{len(cves) - 3}")
    return ", ".join(names)
