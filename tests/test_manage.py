"""Settings, retention, keys, and the management of sources."""

import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from cyberwatch import platform_utils
from cyberwatch.core.config import ConfigError, load_sources
from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.db import Database, SourceHealth
from cyberwatch.core.discover import Feed, find_feeds
from cyberwatch.core.enrich import Enricher
from cyberwatch.core.models import Category, Country, FetchResult, FetchStatus, RawItem
from cyberwatch.core.opml import OpmlError, export_opml, parse_opml
from cyberwatch.core.refresh import due_sources
from cyberwatch.core.secrets import ApiKey, get_key, set_key
from cyberwatch.core.settings import Settings, check_proxy, load_settings, save_settings
from cyberwatch.core.source_editor import SourceEditor, new_id

NOW = datetime.now(UTC)


def test_settings_are_remembered(tmp_path):
    with Database(tmp_path / "a.db") as db:
        assert load_settings(db) == Settings()
        changed = Settings(refresh_minutes=15, close_to_tray=False, retention_days=90)
        save_settings(db, changed)
        assert load_settings(db) == changed


@pytest.mark.parametrize(
    ("address", "valid"),
    [
        ("", True),
        ("http://proxy.example.org:8080", True),
        ("proxy.example.org:8080", False),
        ("http://proxy:port", False),
        ("http://me:secret@proxy.example.org", False),
    ],
)
def test_proxy_addresses(address, valid):
    assert (check_proxy(address) is None) == valid


def test_keys(monkeypatch):
    assert get_key(ApiKey.NVD) is None
    set_key(ApiKey.NVD, "stored")
    assert get_key(ApiKey.NVD) == "stored"
    monkeypatch.setenv("NVD_API_KEY", "from the environment")
    assert get_key(ApiKey.NVD) == "from the environment"
    monkeypatch.delenv("NVD_API_KEY")
    set_key(ApiKey.NVD, "")
    set_key(ApiKey.NVD, "")  # Deleting twice is harmless.
    assert get_key(ApiKey.NVD) is None


def test_the_github_token_only_goes_to_github(tmp_path):
    import asyncio

    sent = {}

    class Http:
        async def get(self, url, *, timeout, headers):
            sent[url] = headers
            raise RuntimeError("enough")

    with Database(tmp_path / "a.db") as db:
        asyncio.run(Enricher(CveStore(db), Http(), github_token="secret").run())
    with_token = {url for url, headers in sent.items() if "Authorization" in headers}
    assert with_token
    assert with_token == {url for url in sent if url.startswith("https://api.github.com/")}
    assert len(with_token) < len(sent)


def test_old_items_are_deleted_and_stay_away(tmp_path, make_source):
    def fetched(*names):
        items = [
            RawItem(
                title=name,
                url=f"https://example.org/{name}",
                published_at=NOW - timedelta(days=1 if name == "new" else 100),
            )
            for name in names
        ]
        return FetchResult(
            source=make_source(), status=FetchStatus.OK, started_at=NOW, items=items
        )

    limit = NOW - timedelta(days=30)
    with Database(tmp_path / "a.db") as db:
        db.save_result(fetched("new", "old", "starred", "noted"))
        db.connection.execute("UPDATE items SET is_starred = 1 WHERE title = 'starred'")
        db.connection.execute("UPDATE items SET notes = 'x' WHERE title = 'noted'")
        assert db.delete_old_items(limit) == 1
        assert db.save_result(fetched("new", "old"), oldest=limit) == 0
        assert db.count_items() == 3
        assert db.search("old") == []


def test_sources_are_fetched_when_due(make_source):
    def tried(minutes_ago):
        return SourceHealth(
            source_id="test",
            last_attempt_at=NOW - timedelta(minutes=minutes_ago),
            last_success_at=None,
            last_error_at=None,
            last_error="",
            consecutive_failures=0,
            item_count=0,
            duration_ms=0,
        )

    source = make_source(refresh_minutes=120)
    assert due_sources([source], {}, NOW) == [source]
    assert due_sources([source], {"test": tried(60)}, NOW) == []
    assert due_sources([source], {"test": tried(119)}, NOW) == [source]
    assert due_sources([make_source(enabled=False)], {}, NOW) == []


# -- Sources -----------------------------------------------------------------


def by_id(path):
    sources, problems = load_sources(path)
    assert problems == []
    return {s.id: s for s in sources}


def test_only_changes_to_bundled_sources_are_written(tmp_path):
    path = tmp_path / "sources.yaml"
    editor = SourceEditor(path)
    source = by_id(path)["zataz"]
    editor.save(replace(source, enabled=not source.enabled))
    assert by_id(path)["zataz"].enabled is not source.enabled
    assert editor.is_changed("zataz")
    assert source.url not in path.read_text("utf-8")

    editor.save(source)  # Back to how it was.
    assert not editor.is_changed("zataz")


def test_every_bundled_source_survives_an_edit(tmp_path):
    path = tmp_path / "sources.yaml"
    before = by_id(path)
    SourceEditor(path).save(*(replace(s, trust_level=6 - s.trust_level) for s in before.values()))
    after = by_id(path)
    assert {k: replace(s, trust_level=6 - s.trust_level) for k, s in after.items()} == before


def test_own_sources(tmp_path, make_source):
    path = tmp_path / "sources.yaml"
    editor = SourceEditor(path)
    mine = make_source(id="mine", name="Segurança", include_pattern="a|b")
    editor.save(mine)
    assert by_id(path)["mine"] == mine
    editor.remove("mine")
    assert "mine" not in by_id(path)
    assert "mine" in path.with_suffix(".yaml.bak").read_text("utf-8")


def test_a_broken_file_is_not_overwritten(tmp_path, make_source):
    path = tmp_path / "sources.yaml"
    path.write_text("sources: [", "utf-8")
    with pytest.raises(ConfigError):
        SourceEditor(path).save(make_source())
    assert path.read_text("utf-8") == "sources: ["


def test_new_ids():
    assert new_id("Sécurité & Co.", set()) == "securite-co"
    assert new_id("News", {"news", "news-2"}) == "news-3"
    assert new_id("安全客", set()) == "source"


def test_opml(make_source):
    source = make_source(
        id="mine", name="A & B", country="BR", language="pt", category="blog", trust_level=4
    )
    api = make_source(id="api", type="json", json={"items_path": "x"})
    text = export_opml([source, api])
    (copy,) = parse_opml(text.encode(), [])
    assert copy == replace(source, id="a-b")
    assert parse_opml(text.encode(), [source]) == []


def test_opml_of_other_programs():
    (one, two) = parse_opml(
        b"""<opml version="1.0"><body><outline text="Security">
        <outline text="One" xmlUrl="https://one.example/feed"/>
        <outline xmlUrl="https://two.example/feed"/><outline xmlUrl="file:///etc/passwd"/>
        </outline></body></opml>""",
        [],
    )
    assert (one.name, one.category, one.country) == ("One", Category.NEWS, Country.INTL)
    assert two.name == "two.example"


@pytest.mark.parametrize(
    "content", [b"", b"<rss/>", b'<!DOCTYPE x [<!ENTITY a "b">]><opml/>', b"<opml>"]
)
def test_files_that_are_not_opml(content):
    with pytest.raises(OpmlError):
        parse_opml(content, [])


def test_feeds_of_a_page():
    page = b"""<html><head><title>My blog</title>
        <link rel="alternate" type="application/rss+xml" href="/feed.xml">
        <link rel="alternate" type="application/atom+xml" title="Comments" href="comments.atom">
        <link rel="alternate" hreflang="fr" href="/fr"><link rel="stylesheet" href="x.css">
        </head><body></body></html>"""
    assert find_feeds(page, "https://example.org/blog/") == [
        Feed("https://example.org/feed.xml", "My blog"),
        Feed("https://example.org/blog/comments.atom", "Comments"),
    ]
    feed = b"<rss version='2.0'><channel><title>News</title></channel></rss>"
    assert find_feeds(feed, "https://example.org/rss") == [Feed("https://example.org/rss", "News")]


# -- Operating systems -------------------------------------------------------


def test_start_at_login_on_linux(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "executable", "/opt/my apps/100%/python")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert not platform_utils.starts_at_login()
    platform_utils.set_start_at_login(True)
    assert platform_utils.starts_at_login()
    entry = (tmp_path / "autostart" / "cyberwatch.desktop").read_text("utf-8")
    assert "100%%" in entry
    assert entry.count('"--minimized"') == 1
    platform_utils.set_start_at_login(False)
    assert not platform_utils.starts_at_login()


@pytest.mark.skipif(sys.platform != "win32", reason="needs the registry")
def test_start_at_login_on_windows(monkeypatch):
    import winreg

    # A key of our own: the real one belongs to the user.
    monkeypatch.setattr(platform_utils, "_RUN_KEY", r"Software\CyberWatchTest")
    try:
        assert not platform_utils.starts_at_login()
        platform_utils.set_start_at_login(True)
        assert platform_utils.starts_at_login()
        platform_utils.set_start_at_login(False)
        platform_utils.set_start_at_login(False)
        assert not platform_utils.starts_at_login()
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\CyberWatchTest")


def test_the_packaged_command_line_starts_the_window_program(monkeypatch, tmp_path):
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr("sys.executable", str(tmp_path / "cyberwatch-cli.exe"))
    assert platform_utils.launch_command("--minimized") == [str(tmp_path / "CyberWatch.exe"), "--minimized"]
