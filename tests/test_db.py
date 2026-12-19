import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from cyberwatch.core.db import Database, DatabaseTooNewError, fts_query
from cyberwatch.core.models import CacheValidators, FetchResult, FetchStatus, RawItem

NOW = datetime(2026, 12, 19, 12, tzinfo=UTC)


@pytest.fixture
def db(tmp_path):
    with Database(tmp_path / "test.db") as database:
        yield database


@pytest.fixture
def result(make_source):
    def build(*items: RawItem, source=None, **overrides) -> FetchResult:
        values = {
            "source": source or make_source(),
            "status": FetchStatus.OK,
            "started_at": NOW,
            "items": list(items),
            "validators": CacheValidators(fingerprint="f", etag='"v1"'),
        }
        return FetchResult(**(values | overrides))

    return build


def raw(title="Title", url="https://example.org/a", **kwargs) -> RawItem:
    return RawItem(title=title, url=url, **kwargs)


def test_items_are_stored_once(db, result):
    assert db.save_result(result(raw(), raw("B", "https://example.org/b"))) == 2
    assert db.save_result(result(raw())) == 0
    assert db.count_items() == 2


def test_revised_items_are_updated_and_keep_user_state(db, result):
    db.save_result(result(raw("Old wording")))
    db.connection.execute("UPDATE items SET is_starred = 1, title_en = 'cached'")
    db.save_result(result(raw("New wording")))
    [row] = db.search("wording")
    assert (row["title"], row["title_en"], row["is_starred"]) == ("New wording", None, 1)
    assert db.search("old") == []


def test_unchanged_items_keep_their_translation(db, result):
    db.save_result(result(raw()))
    db.connection.execute("UPDATE items SET title_en = 'cached'")
    db.save_result(result(raw()))
    assert db.search("cached")


def test_another_source_does_not_overwrite(db, result, make_source):
    db.save_result(result(raw("From the first")))
    db.save_result(result(raw("From the second"), source=make_source(id="second")))
    assert db.search("second") == []
    assert len(db.search("first")) == 1


def test_search(db, result):
    db.save_result(
        result(
            raw("Vulnérabilité critique", summary="Affects CVE-2026-1234 in FortiOS"),
            raw("Unrelated", "https://example.org/b", summary="CVE-2026-12345"),
        )
    )
    assert [r["title"] for r in db.search("vulnerabilite")] == ["Vulnérabilité critique"]
    assert [r["title"] for r in db.search("critique forti")] == ["Vulnérabilité critique"]
    assert len(db.search("CVE-2026-1234")) == 2  # Also a prefix of the other one.
    assert len(db.search('"CVE-2026-1234" FortiOS')) == 1
    for text in ('"', "AND OR (", "a* NEAR/2 ^", "   ", "col:x", "-"):
        db.search(text)


def test_fts_query():
    assert fts_query('cisco "remote code"') == '"cisco" "remote code"*'
    assert fts_query("") == ""


def test_index_follows_deletions(db, result):
    db.save_result(result(raw("Ephemeral")))
    db.connection.execute("DELETE FROM items")
    assert db.search("ephemeral") == []
    db.connection.execute("INSERT INTO items_fts (items_fts, rank) VALUES ('integrity-check', 1)")


def test_implausible_future_dates_are_dropped(db, result):
    db.save_result(result(raw(published_at=NOW + timedelta(days=400))))
    [row] = db.search("title")
    assert row["published_at"] is None
    assert row["sort_date"] == int(NOW.timestamp())


def test_articles_in_the_summary_become_full_text(db, result):
    db.save_result(result(raw(summary="word " * 1000)))
    [row] = db.search("title")
    assert len(row["raw_summary"]) <= 1500
    assert len(row["full_text"]) == 5000


def test_health_history(db, result):
    db.save_result(result(raw()))
    later = NOW + timedelta(hours=1)
    for _ in range(2):
        db.save_result(
            result(status=FetchStatus.ERROR, error="HTTP 500", started_at=later, validators=None)
        )
    health = db.load_health()["test"]
    assert health.consecutive_failures == 2
    assert health.last_error == "HTTP 500"
    assert health.last_success_at == NOW
    assert health.item_count == 1
    # A failure must not discard the validators of the last success.
    assert db.load_validators()["test"].etag == '"v1"'

    db.save_result(result(status=FetchStatus.NOT_MODIFIED, validators=None, started_at=later))
    assert db.load_health()["test"].consecutive_failures == 0
    assert db.load_validators()["test"].etag == '"v1"'


def test_failed_save_leaves_nothing_behind(db, result, monkeypatch):
    def fail(_result):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(db, "_record_health", fail)
    with pytest.raises(sqlite3.OperationalError):
        db.save_result(result(raw()))
    assert db.count_items() == 0


def test_reopening_keeps_data_and_newer_schemas_are_refused(tmp_path, result):
    path = tmp_path / "reopen.db"
    with Database(path) as db:
        db.save_result(result(raw()))
    with Database(path) as db:
        assert db.count_items() == 1
        db.connection.execute("PRAGMA user_version = 999")
    with pytest.raises(DatabaseTooNewError):
        Database(path)
