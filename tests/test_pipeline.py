import asyncio
import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from cyberwatch.core import db as db_module
from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.db import Database
from cyberwatch.core.models import (
    CveRecord,
    FetchResult,
    FetchStatus,
    ItemType,
    KevEntry,
    RawItem,
)
from cyberwatch.core.pipeline import WATCHLIST_SETTING, Pipeline, site_of
from cyberwatch.core.rules import bundled_rules

NOW = datetime(2026, 12, 19, 12, tzinfo=UTC)


@pytest.fixture
def db(tmp_path):
    with Database(tmp_path / "test.db") as database:
        yield database


@pytest.fixture
def pipeline(db, bundled):
    return Pipeline(db, bundled_rules(), bundled.values())


@pytest.fixture
def store(db, bundled):
    def run(source_id, title, url, **kwargs):
        raw = RawItem(title=title, url=url, published_at=NOW, **kwargs)
        db.save_result(
            FetchResult(
                source=bundled[source_id], status=FetchStatus.OK, started_at=NOW, items=[raw]
            )
        )

    return run


def rows(db):
    return {r["source_id"]: r for r in db.connection.execute("SELECT * FROM items")}


def test_from_text_to_ranking(db, pipeline, store):
    store("the-register", "Cisco flaw already under attack", "https://www.theregister.com/a",
          summary="CVE-2026-1111 lets attackers in")  # fmt: skip
    store("cert-eu", "Critical Vulnerability in Cisco ASA (CVE-2026-1111)",
          "https://cert.europa.eu/b")  # fmt: skip
    store("nvd", "CVE-2026-1111: A flaw", "https://nvd.nist.gov/vuln/detail/CVE-2026-1111")
    store("the-record", "Italy passes social media bill", "https://therecord.media/c")
    asyncio.run(pipeline.run(None))

    found = rows(db)
    assert found["the-register"]["item_type"] == "exploited"
    assert found["the-register"]["cluster_id"] == found["nvd"]["cluster_id"]
    assert found["the-record"]["cluster_id"] == found["the-record"]["id"]
    details = {f["name"]: f for f in json.loads(found["nvd"]["score_details"])}
    # NVD takes part in the story, but does not count as a site reporting it.
    assert details["Corroboration"]["detail"] == "reported by 2 sites"

    top = db.top_stories()
    assert [r["source_id"] for r in top] == ["the-register", "the-record"]
    assert [r["others"] for r in top] == [2, 0]
    assert [r["source_id"] for r in db.top_stories(levels=["info"])] == ["the-record"]


def test_cve_data_raises_scores_and_adds_entities(db, pipeline, store):
    store("nvd", "CVE-2026-1111: A flaw", "https://nvd.nist.gov/vuln/detail/CVE-2026-1111")
    asyncio.run(pipeline.run(None))
    before = rows(db)["nvd"]["score"]

    cves = CveStore(db)
    record = CveRecord(
        id="CVE-2026-1111",
        description="A flaw",
        cvss3_score=9.8,
        cwes=["CWE-78"],
        products=[("checkpoint", "Gateway")],
    )
    cves.save_nvd([record], [record.id], NOW)
    cves.replace_kev([KevEntry(cve_id=record.id, added_at=NOW, ransomware=True)])
    pipeline.rank(NOW)
    after = rows(db)["nvd"]
    assert after["score"] > before + 50
    assert after["level"] == "critical"
    entities = db.entities_by_item()[after["id"]]
    assert entities["vendor"] == {"Check Point"}
    assert entities["weakness"] == {"Command injection"}


def test_background_cves_of_a_story_count_less(db, pipeline, store):
    summary = "The agency failed to patch CVE-2017-1111"
    store("the-record", "Agency was hacked", "https://a.example/1", summary=summary)
    store("krebs", "Agency was hacked through CVE-2017-1111", "https://b.example/2")
    cves = CveStore(db)
    cves.replace_kev([KevEntry(cve_id="CVE-2017-1111", added_at=NOW, ransomware=False)])
    asyncio.run(pipeline.run(None))
    assert rows(db)["the-record"]["score"] < rows(db)["krebs"]["score"]
    assert "only mentioned" in rows(db)["the-record"]["score_details"]


def test_watchlist(db, pipeline, store):
    store("krebs", "FortiGate devices in the news", "https://krebsonsecurity.com/1")
    store("zataz", "Something about Ciscology", "https://www.zataz.com/1")
    db.set_setting(WATCHLIST_SETTING, ["fortinet", "cisco", " "])
    asyncio.run(pipeline.run(None))
    # Matches the vendor behind the product, but only whole words.
    assert "Watchlist" in rows(db)["krebs"]["score_details"]
    assert "Watchlist" not in rows(db)["zataz"]["score_details"]


def test_only_new_and_revised_items_are_analyzed(db, pipeline, store):
    store("krebs", "Old title", "https://krebsonsecurity.com/1")
    assert pipeline.analyze() == 1
    assert pipeline.analyze() == 0
    store("krebs", "Ransomware hits a bank", "https://krebsonsecurity.com/1")
    assert pipeline.analyze() == 1
    assert rows(db)["krebs"]["item_type"] == "ransomware"


def test_changed_source_settings_redo_only_its_items(db, bundled, pipeline, store):
    store("krebs", "Something new", "https://krebsonsecurity.com/1")
    store("zataz", "Autre chose", "https://www.zataz.com/1")
    assert pipeline.analyze() == 2
    changed = replace(bundled["krebs"], item_type=ItemType.POLICY)
    assert Pipeline(db, bundled_rules(), [changed, bundled["zataz"]]).analyze() == 1
    assert rows(db)["krebs"]["item_type"] == "policy"


def test_changed_rules_redo_everything(db, bundled, pipeline, store):
    store("krebs", "Something new from Acme", "https://krebsonsecurity.com/1")
    pipeline.analyze()
    rules = bundled_rules()
    rules.entities = rules.entities | {"vendor": {"Acme": []}}
    assert Pipeline(db, rules, bundled.values()).analyze() == 1
    pipeline.rank(NOW)
    assert db.entities_by_item()[rows(db)["krebs"]["id"]]["vendor"] == {"Acme"}


def test_items_of_removed_sources_are_still_processed(db, store):
    store("krebs", "Ransomware hits a bank", "https://krebsonsecurity.com/1")
    asyncio.run(Pipeline(db, bundled_rules(), []).run(None))
    assert rows(db)["krebs"]["score"] > 0


def test_enrichment_sources_do_not_produce_items(db, store):
    store("epss", "CVE-2026-1: 0.9", "https://api.first.org/1")
    assert db.count_items() == 0
    assert "epss" in db.load_health()


def test_site_of():
    assert site_of("https://www.ncsc.gov.uk/a") == site_of("https://ncsc.gov.uk/") == "ncsc.gov.uk"
    assert site_of("https://blog.talosintelligence.com/") == "talosintelligence.com"
    assert site_of("https://www.bsi.bund.de/x") == "bund.de"
    assert site_of("https://www.cisoadvisor.com.br/") == "cisoadvisor.com.br"


def test_upgrade_from_the_first_schema(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    with monkeypatch.context() as patch:
        patch.setattr(db_module, "_MIGRATIONS", db_module._MIGRATIONS[:1])
        Database(path).close()
    old = sqlite3.connect(path)
    for source_id in ("epss", "krebs"):
        old.execute(
            "INSERT INTO items (id, source_id, url, country, language, title, fetched_at, "
            "is_starred) VALUES (:id, :id, 'https://e.org', 'US', 'en', :id, 1, 1)",
            {"id": source_id},
        )
    old.commit()
    old.close()
    with Database(path) as db:
        assert db.schema_version == len(db_module._MIGRATIONS)
        # What phase 1 stored by mistake is gone; the rest awaits analysis.
        assert [r["id"] for r in db.items_to_analyze("krebs", "x")] == ["krebs"]
        assert db.source_ids() == ["krebs"]
        assert rows(db)["krebs"]["is_starred"] == 1
        assert db.search("epss") == []
