from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from cyberwatch.core.models import ItemType, Level
from cyberwatch.core.rules import RULE_FILES, Rules, bundled_rules, load_rules, merge
from cyberwatch.core.scoring import CveFacts, ItemFacts, Scorer

NOW = datetime(2026, 12, 19, tzinfo=UTC)
BAD = CveFacts(
    id="CVE-2026-1",
    cvss=9.8,
    epss=0.95,
    in_kev=True,
    exploit_origins=frozenset({"metasploit"}),
)


@pytest.fixture(scope="module")
def scorer():
    return Scorer(bundled_rules())


def facts(**kwargs) -> ItemFacts:
    return ItemFacts(**({"item_type": ItemType.NEWS, "date": NOW} | kwargs))


def points(score, name):
    return next((f.points for f in score.factors if f.name == name), 0)


def test_the_explanation_adds_up(scorer):
    score = scorer.score(
        facts(
            item_type=ItemType.RANSOMWARE,
            cves=[CveFacts(id="CVE-2026-2", cvss=5.0, epss=0.2)],
            sectors=frozenset({"health"}),
            reporting_sites=4,
            watchlist_matches=["Cisco"],
            date=NOW - timedelta(days=7),
        ),
        NOW,
    )
    assert sum(f.points for f in score.factors) == pytest.approx(score.value, abs=0.1)
    assert {f.name for f in score.factors} == {
        "Type", "Severity", "EPSS", "Source trust", "Corroboration", "Watchlist", "Age",
    }  # fmt: skip


def test_levels_make_sense(scorer):
    def level(**kwargs):
        return scorer.score(facts(**kwargs), NOW).level

    assert level(item_type=ItemType.EXPLOITED, cves=[BAD]) is Level.CRITICAL
    new_cve = CveFacts(id="CVE-2026-3", cvss=9.8)
    assert level(item_type=ItemType.VULNERABILITY, cves=[new_cve]) is Level.HIGH
    assert level(item_type=ItemType.ADVISORY, stated_level="high") is Level.MEDIUM
    assert level(item_type=ItemType.ADVISORY, stated_level="low") is Level.LOW
    assert level(item_type=ItemType.NEWS) is Level.INFO


def test_scores_stay_within_bounds(scorer):
    score = scorer.score(
        facts(item_type=ItemType.EXPLOITED, cves=[BAD], reporting_sites=500, trust_level=5), NOW
    )
    assert score.value == 100


def test_each_signal_raises_the_score(scorer):
    base = facts(item_type=ItemType.VULNERABILITY, cves=[CveFacts(id="CVE-2026-1", cvss=7.5)])
    start = scorer.score(base, NOW).value
    cve = base.cves[0]
    better = [
        replace(base, cves=[replace(cve, cvss=9.8)]),
        replace(base, cves=[replace(cve, in_kev=True)]),
        replace(base, cves=[replace(cve, epss=0.6)]),
        replace(base, cves=[replace(cve, ssvc_exploitation="active")]),
        replace(base, cves=[replace(cve, has_exploit_reference=True)]),
        replace(base, cves=[replace(cve, exploit_origins=frozenset({"github"}))]),
        replace(base, says_exploited=True),
        replace(base, says_public_exploit=True),
        replace(base, official_alert=True),
        replace(base, reporting_sites=2),
        replace(base, trust_level=5),
        replace(base, watchlist_matches=["x"]),
    ]
    for changed in better:
        assert scorer.score(changed, NOW).value > start, changed


def test_mentioned_cves_count_less(scorer):
    about = facts(item_type=ItemType.INCIDENT, cves=[BAD])
    mentions = replace(about, only_mentioned=True)
    nothing = replace(about, cves=[])
    full, partial, none = (scorer.score(f, NOW).value for f in (about, mentions, nothing))
    assert none < partial < full
    assert "only mentioned" in next(
        f.detail for f in scorer.score(mentions, NOW).factors if f.name == "EPSS"
    )


def test_own_claims_are_not_reduced(scorer):
    # The text says so itself: that does not depend on the CVEs it mentions.
    claim = facts(cves=[CveFacts(id="CVE-2026-1", ssvc_exploitation="active")],
                  only_mentioned=True, says_exploited=True)  # fmt: skip
    assert points(scorer.score(claim, NOW), "Exploitation") == 15


def test_age(scorer):
    def value(days):
        return scorer.score(facts(cves=[BAD], date=NOW - timedelta(days=days)), NOW).value

    assert value(0) == value(1.9)
    assert value(2) > value(5) > value(12) > value(30)
    assert value(30) == value(3000) > 0  # The floor.
    assert value(-0.5) == value(0)  # Clocks and time zones disagree.


def test_merge():
    base = {"a": {"x": 1, "y": [1, 2]}, "b": 5}
    assert merge(base, {"a": {"y": ["+", 3]}}) == {"a": {"x": 1, "y": [1, 2, 3]}, "b": 5}
    assert merge(base, {"a": {"y": [3]}, "c": 1})["a"] == {"x": 1, "y": [3]}
    assert base["a"]["y"] == [1, 2]


def test_user_rules(tmp_path):
    (tmp_path / "scoring.yaml").write_text("watchlist: 40\nlevels: {critical: 90}\n", "utf-8")
    (tmp_path / "entities.yaml").write_text("vendor: {Acme: [acme corp]}\n", "utf-8")
    rules, problems = load_rules(tmp_path)
    assert problems == []
    assert rules.scoring["watchlist"] == 40
    assert rules.scoring["levels"] == {"critical": 90, "high": 45, "medium": 30, "low": 15}
    assert "Acme" in rules.entities["vendor"] and "Cisco" in rules.entities["vendor"]
    assert rules.analysis_fingerprint != bundled_rules().analysis_fingerprint


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("scoring", "severity: {points_per_cvss: lots}"),
        ("scoring", "type: 5"),
        ("scoring", "recency: {half_life_days: 0}"),
        ("scoring", "clustering: {title_similarty: 80}"),
        ("item_types", "types: {phishing: ['(']}"),
        ("item_types", "types: {unheard-of: ['x']}"),
        ("item_types", "exploited: 5"),
        ("entities", "vendor: {Acme: ['[']}"),
        ("entities", "- a list"),
        ("entities", "vendor: ["),
    ],
)
def test_mistakes_in_user_rules_are_reported_and_ignored(tmp_path, name, text):
    (tmp_path / f"{name}.yaml").write_text(text, "utf-8")
    rules, problems = load_rules(tmp_path)
    assert len(problems) == 1 and problems[0].startswith(f"{name}.yaml")
    default = bundled_rules()
    assert all(getattr(rules, n) == getattr(default, n) for n in RULE_FILES)


def test_weights_are_validated_when_loaded():
    rules = bundled_rules()
    for removed in ("epss", "levels", "mentioned_share", "public_exploit"):
        broken = {k: v for k, v in rules.scoring.items() if k != removed}
        with pytest.raises(ValueError, match="weight"):
            Scorer(Rules({"item_types": {}, "entities": {}, "scoring": broken, "glossary": {}}))
