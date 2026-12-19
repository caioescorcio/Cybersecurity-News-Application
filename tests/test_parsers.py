"""Every parser, against trimmed copies of real responses (2026-12-19)."""

from datetime import UTC, datetime

import pytest

from cyberwatch.sources import SourceError, create_source
from cyberwatch.sources.json_api import lookup, render


@pytest.mark.parametrize(
    ("source_id", "filename", "count"),
    [
        ("cert-fr-alerts", "certfr_alerts.xml", 3),
        ("cert-bund", "certbund.xml", 2),
        ("bsi-warnings", "bsi_csw.xml", 2),
        ("cert-eu", "certeu.xml", 1),
        ("zdi-upcoming", "zdi_upcoming.xml", 3),
        ("cert-br", "certbr.xml", 3),
        ("cccs-alerts", "cccs.atom", 2),
        ("anquanke", "anquanke.xml", 2),
        ("cisa-kev", "kev.json", 2),
        ("nvd", "nvd.json", 2),
        ("cisa-ics", "cisa_csaf.json", 2),
    ],
)
def test_entries_are_complete(parse_fixture, source_id, filename, count):
    items = parse_fixture(source_id, filename)
    assert len(items) == count
    for item in items:
        assert item.title
        assert item.url.startswith(("https://", "http://"))
        assert item.published_at is not None
        assert item.published_at.tzinfo is UTC
        assert datetime(2015, 1, 1, tzinfo=UTC) < item.published_at
        assert "<" not in item.summary


def test_rdf_feed(parse_fixture):
    # Any feed source can read RSS 1.0, whose dates come from Dublin Core.
    items = parse_fixture("cert-eu", "jpcert.rdf")
    assert [i.published_at for i in items][0] == datetime(2026, 12, 1, 4, 20, tzinfo=UTC)


def test_relative_links_and_missing_dates(parse_fixture):
    first = parse_fixture("seebug-vulns", "seebug.xml")[0]
    assert first.url == "https://www.seebug.org/vuldb/ssvid-100019"
    assert first.published_at is None
    assert "CVE-2026-143945" in first.title


def test_local_times_are_converted(parse_fixture):
    anquanke = parse_fixture("anquanke", "anquanke.xml")[0]
    assert anquanke.published_at == datetime(2026, 12, 16, 10, 30, 5, tzinfo=UTC)
    cert_eu = parse_fixture("cert-eu", "certeu.xml")[0]
    assert cert_eu.published_at == datetime(2026, 12, 17, 10, 31, 50, tzinfo=UTC)


def test_kev_mapping(parse_fixture):
    first = parse_fixture("cisa-kev", "kev.json")[0]
    assert first.title.startswith("CVE-2026-152070: Acronis Backup")
    assert first.url.endswith("?field_cve=CVE-2026-152070")
    assert first.tags == ["CVE-2026-152070", "Acronis", "Acronis Backup"]


def test_cisa_medical_advisories_have_their_own_path(parse_fixture):
    industrial, medical = parse_fixture("cisa-ics", "cisa_csaf.json")
    assert "/news-events/ics-advisories/icsa-" in industrial.url
    assert "/news-events/ics-medical-advisories/icsma-" in medical.url


def test_hostile_xml_is_harmless(make_source, tmp_path):
    """No local file is read, and nothing grows out of proportion."""
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET")
    bomb = "<!ENTITY b0 '0123456789'>" + "".join(
        f"<!ENTITY b{i} '{f'&b{i - 1};' * 10}'>" for i in range(1, 9)
    )
    for definitions, entity in (
        (f"<!ENTITY x SYSTEM '{secret.as_uri()}'>", "&x;"),
        (bomb, "&b8;"),
    ):
        feed = (
            f"<!DOCTYPE rss [{definitions}]><rss version='2.0'><channel><item><title>T</title>"
            f"<link>https://example.org/1</link><description>{entity}</description>"
            "</item></channel></rss>"
        )
        for item in create_source(make_source()).parse(feed.encode(), "https://example.org/"):
            assert "TOPSECRET" not in item.summary
            assert len(item.summary) < 1000


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"", "empty response"),
        (b"<!DOCTYPE html><html><body>Hi</body></html>", "web page instead of a feed"),
        (b"plain text", "not a valid RSS"),
    ],
)
def test_non_feeds_are_explained(make_source, content, message):
    with pytest.raises(SourceError, match=message):
        create_source(make_source()).parse(content, "https://example.org/")


def test_bot_challenge_is_recognized(parse_fixture):
    with pytest.raises(SourceError, match="bot protection"):
        parse_fixture("cert-sante", "bot_challenge.html")


def test_valid_feed_without_entries(make_source):
    content = b"<rss version='2.0'><channel><title>x</title></channel></rss>"
    assert create_source(make_source()).parse(content, "https://example.org/") == []


def test_unusable_entries_are_skipped(make_source):
    content = b"""<rss version='2.0'><channel>
        <item><title>No link</title></item>
        <item><link>https://example.org/untitled</link></item>
        <item><title>Evil</title><link>javascript:alert(1)</link></item>
        <item><title>Good</title><link>https://example.org/good</link></item>
    </channel></rss>"""
    items = create_source(make_source()).parse(content, "https://example.org/")
    assert [i.title for i in items] == ["Good"]


@pytest.mark.parametrize("content", [b"<html>", b'{"other": 1}', b'{"rows": {}}'])
def test_unexpected_json(make_source, content):
    config = make_source(type="json", json={"items_path": "rows", "fields": {}})
    with pytest.raises(SourceError):
        create_source(config).parse(content, "https://example.org/")


def test_json_templates():
    data = {"a": {"b": [{"c": "X"}]}, "n": 0}
    assert lookup(data, "a.b.0.c") == "X"
    assert lookup(data, "a.b.7.c") is None
    assert lookup(data, "") is data
    assert render("{a.b.0.c|lower}-{n}-{missing}-{a}", data) == "x-0--"
