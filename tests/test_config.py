import pytest

from cyberwatch.core.config import ConfigError, load_sources
from cyberwatch.core.models import Country, SourceType


def test_bundled_sources_are_sound(bundled):
    enabled = [s for s in bundled.values() if s.enabled]
    assert {s.country for s in enabled} == set(Country)
    assert all(s.note for s in bundled.values() if not s.enabled), "say why it is off"
    # Pages are heavier than feeds, and were not made for programs.
    assert all(s.refresh_minutes >= 180 for s in enabled if s.type is SourceType.HTML)


def test_user_file_overrides_and_adds(tmp_path, bundled):
    user = tmp_path / "sources.yaml"
    user.write_text(
        """
sources:
  - id: zataz
    enabled: false
  - {id: mine, name: Mine, url: "https://example.org/rss", type: rss, country: US,
     language: en, category: blog, trust_level: 2}
""",
        encoding="utf-8",
    )
    sources, problems = load_sources(user)
    merged = {s.id: s for s in sources}
    assert problems == []
    assert merged["zataz"].enabled is False
    assert merged["zataz"].url == bundled["zataz"].url
    assert merged["mine"].name == "Mine"
    assert len(merged) == len(bundled) + 1


def test_bad_user_entries_do_not_affect_the_rest(tmp_path, bundled):
    user = tmp_path / "sources.yaml"
    user.write_text(
        "sources:\n  - {id: zataz, trust_level: 9}\n  - {id: krebs, enabled: false}\n",
        encoding="utf-8",
    )
    sources, problems = load_sources(user)
    merged = {s.id: s for s in sources}
    assert merged["zataz"] == bundled["zataz"]
    assert merged["krebs"].enabled is False
    assert len(problems) == 1 and "trust_level" in problems[0]


@pytest.mark.parametrize("text", ["sources: [", "- just\n- a list", "sources: 5", "\x00"])
def test_broken_user_file_falls_back_to_defaults(tmp_path, bundled, text):
    user = tmp_path / "sources.yaml"
    user.write_text(text, encoding="utf-8")
    sources, problems = load_sources(user)
    assert len(sources) == len(bundled)
    assert len(problems) <= 1


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"country": "XX"}, "expected one of"),
        ({"url": "ftp://example.org"}, "must start with http"),
        ({"trust_level": 0}, "between 1 and 5"),
        ({"trust_level": "high"}, "between 1 and 5"),
        ({"refresh_minutes": 0}, "positive number"),
        ({"include_pattern": "("}, "invalid include_pattern"),
        ({"timezone": "Mars/Base"}, "unknown timezone"),
        ({"type": "json"}, "needs a 'json' mapping"),
        ({"colour": "red"}, "unknown field"),
        ({"id": "Not Valid"}, "id may only contain"),
    ],
)
def test_validation_messages(make_source, override, message):
    with pytest.raises(ConfigError, match=message):
        make_source(**override)
