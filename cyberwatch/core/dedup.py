"""Groups items that report the same CVE or event."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta

from rapidfuzz import fuzz, process

#: Words that headlines share without being about the same thing.
_NOISE = re.compile(
    r"\b(?:CVE-\d{4}-\d+|the|and|for|with|from|into|that|this|after|over|new|security|cyber\w*|"
    r"hackers?|hacking|attack\w*|vulnerabilit\w+|flaws?|critical|critique|kritische\w*|exploit\w*|"
    r"data|breach|malware|ransomware|update[sd]?|patch\w*|les|des|une?|dans|pour|sur|der|die|das|"
    r"und|mit|von|für|ein\w?|para|com|uma?|dos?|das?)\b",
    re.I,
)
_NON_WORD = re.compile(r"[^\w]+")
#: A title needs this many telling words for its similarity to mean anything.
_MIN_WORDS = 3


@dataclass(frozen=True, slots=True, kw_only=True)
class Candidate:
    """The part of an item that matters for grouping."""

    id: str
    title: str
    language: str
    site: str
    date: datetime
    cves: frozenset[str] = frozenset()
    #: False for advisories and database entries, whose titles follow
    #: templates: "Multiple Vulnerabilities in X Could Allow for...".
    free_title: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class ClusterOptions:
    title_similarity: float = 72
    title_window_hours: float = 72
    cve_window_days: float = 30
    max_cves: int = 5

    def __post_init__(self) -> None:
        for option in fields(self):
            value = getattr(self, option.name)
            if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
                raise ValueError(f"clustering: {option.name} must be a positive number")


@dataclass(slots=True)
class _Cluster:
    cves: frozenset[str]
    members: list[Candidate] = field(default_factory=list)


def title_key(title: str) -> str:
    """Reduce a headline to the words that tell it apart."""
    return " ".join(_NON_WORD.sub(" ", _NOISE.sub(" ", title.lower())).split())


def cluster(items: Iterable[Candidate], options: ClusterOptions) -> dict[str, str]:
    """Map each item id to its cluster id, which is the id of its oldest item."""
    items = sorted(items, key=lambda i: (i.date, i.id))
    clusters = _by_cve(items, options)
    _merge_by_title(items, clusters, options)
    result = {}
    for group in {id(c): c for c in clusters.values()}.values():
        oldest = min(group.members, key=lambda i: (i.date, i.id))
        result.update((member.id, oldest.id) for member in group.members)
    return result


def _by_cve(items: list[Candidate], options: ClusterOptions) -> dict[str, _Cluster]:
    """Group items by CVE. Every item ends up in a cluster, maybe alone.

    A cluster keeps the CVEs of its first item. If it took those of each new
    member, unrelated groups would chain into one another.
    """
    window = timedelta(days=options.cve_window_days)
    clusters: dict[str, _Cluster] = {}
    by_cve: defaultdict[str, list[_Cluster]] = defaultdict(list)
    # Items naming more CVEs go first: the entries of single CVEs then join them.
    for item in sorted(items, key=lambda i: -len(i.cves)):
        target = None
        if 0 < len(item.cves) <= options.max_cves:
            nearby = {id(c): c for cve in sorted(item.cves) for c in by_cve[cve]}
            eligible = [
                c
                for c in nearby.values()
                if 2 * len(c.cves & item.cves) >= min(len(c.cves), len(item.cves))
                and any(abs(m.date - item.date) <= window for m in c.members)
            ]
            target = max(eligible, key=lambda c: len(c.cves & item.cves), default=None)
        if target is None:
            target = _Cluster(item.cves)
            if 0 < len(item.cves) <= options.max_cves:
                for cve in item.cves:
                    by_cve[cve].append(target)
        target.members.append(item)
        clusters[item.id] = target
    return clusters


def _merge_by_title(
    items: list[Candidate], clusters: dict[str, _Cluster], options: ClusterOptions
) -> None:
    """Merge the clusters of items with similar headlines, close in time."""
    window = timedelta(hours=options.title_window_hours)
    by_language: defaultdict[str, list[tuple[Candidate, str]]] = defaultdict(list)
    for item in items:
        key = title_key(item.title)
        # Chinese has no spaces: there, length is what counts.
        telling = len(key.split()) >= _MIN_WORDS or (item.language == "zh" and len(key) >= 8)
        if item.free_title and telling:
            by_language[item.language].append((item, key))

    for group in by_language.values():
        start = 0
        for index, (item, key) in enumerate(group):
            while item.date - group[start][0].date > window:
                start += 1
            earlier = [k for _, k in group[start:index]]
            matches = process.extract(
                key,
                earlier,
                scorer=fuzz.token_set_ratio if item.language != "zh" else fuzz.ratio,
                score_cutoff=options.title_similarity,
                limit=5,
            )
            for text, _score, offset in matches:
                other = group[start + offset][0]
                if other.site != item.site and _share_enough_words(key, text, item.language):
                    if _merge(clusters, clusters[other.id], clusters[item.id]):
                        break


def _share_enough_words(a: str, b: str, language: str) -> bool:
    """Guard against short titles that are a subset of longer ones."""
    return language == "zh" or len(set(a.split()) & set(b.split())) >= _MIN_WORDS


def _merge(clusters: dict[str, _Cluster], into: _Cluster, other: _Cluster) -> bool:
    if into is other:
        return True
    if into.cves and other.cves and not into.cves & other.cves:
        return False  # Alike, but about different vulnerabilities.
    into.cves = into.cves or other.cves
    into.members += other.members
    for member in other.members:
        clusters[member.id] = into
    return True
