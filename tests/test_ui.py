"""The queries behind the window, and the window itself without a screen."""

import asyncio
import os
from datetime import UTC, datetime, timedelta

import pytest

from cyberwatch.core import paths
from cyberwatch.core.cvss import explain_vector
from cyberwatch.core.db import Database
from cyberwatch.core.models import FetchResult, FetchStatus, RawItem
from cyberwatch.core.pipeline import Pipeline
from cyberwatch.core.query import (
    ItemFilter,
    Sort,
    facets,
    find_stories,
    product_names,
    related_items,
    save_view,
    set_notes,
    set_read,
    set_starred,
)
from cyberwatch.core.rules import bundled_rules
from cyberwatch.core.stats import compute_stats

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QUrl
from PySide6.QtGui import QIcon
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from cyberwatch.app import create_window
from cyberwatch.ui.detail_view import Mode, is_download, load_details, render
from cyberwatch.ui.filters_panel import to_filter
from cyberwatch.ui.theme import DARK
from cyberwatch.ui.tray import Tray

NOW = datetime.now(UTC)


@pytest.fixture
def db(isolated_home, bundled):
    """Three stories: an exploited flaw told by two sites, a German one and an old one."""
    path = paths.database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with Database(path) as database:
        for source_id, title, age_days, summary in (
            ("the-register", "Cisco flaw already under attack", 0, "CVE-2026-1111 is <b>bad"),
            ("cert-eu", "Critical Vulnerability in Cisco ASA (CVE-2026-1111)", 1, ""),
            ("heise-security", "Neue <script>Angriffe</script> auf Krankenhäuser", 2, ""),
            ("the-record", "Italy passes social media bill", 40, ""),
        ):
            item = RawItem(
                title=title,
                url=f"https://example.org/{source_id}",
                published_at=NOW - timedelta(days=age_days),
                summary=summary,
            )
            database.save_result(
                FetchResult(
                    source=bundled[source_id],
                    status=FetchStatus.OK,
                    started_at=NOW,
                    items=[item],
                )
            )
        with database.connection as connection:
            connection.execute(
                "INSERT INTO cves (id, kev_added, cvss3_score, epss, epss_percentile, "
                "has_patch, cwes, products) "
                "VALUES ('CVE-2026-1111', 0, 9.8, 0.4, 0.97, 1, '[\"CWE-787\"]', "
                "'[[\"cisco\", \"adaptive_security_appliance\"]]')"
            )
        database.set_setting("watchlist", ["Italy"])
        asyncio.run(Pipeline(database, bundled_rules(), bundled.values()).run(None))
        yield database


def found(db, sort=Sort.CRITICALITY, **wanted):
    return [s.source_id for s in find_stories(db, ItemFilter(**wanted), sort)]


def test_filters(db):
    first, *others = find_stories(db, ItemFilter())
    assert first.others == 1
    assert len(others) == 2
    cisco = first.source_id
    assert found(db, kev_only=True) == [cisco]
    assert found(db, exploit_only=True) == []
    assert found(db, countries=frozenset({"DE"})) == ["heise-security"]
    assert found(db, text="social med") == ["the-record"]
    assert "the-record" not in found(db, since=NOW - timedelta(days=30))
    assert found(db, kev_only=True, countries=frozenset({"DE"})) == []
    assert found(db, Sort.NEWEST)[-1] == "the-record"
    assert found(db, Sort.CVSS)[0] == cisco


def test_filters_of_the_panel(db, bundled):
    def shown(text="", **state):
        wanted = to_filter(state, text, bundled.values(), NOW)
        return {s.source_id for s in find_stories(db, wanted)}

    cisco = shown(show=["kev"])
    everything = shown()
    assert len(cisco) == 1
    assert len(everything) == 3
    assert shown(show=["patch"]) == cisco
    assert shown(cvss=[9, 10]) == cisco
    assert shown(cvss=[0, 9]) == set()
    assert shown(epss=[40, 100]) == cisco
    assert shown(product="security app") == cisco
    assert shown(product="100%") == set()
    assert shown(weakness=["Memory corruption"]) == cisco
    assert shown(weakness=["Memory corruption"], platform=["macOS"]) == set()
    assert shown(languages=["de"]) == {"heise-security"}
    assert shown(categories=["gov-cert"]) == {"cert-eu"}
    assert shown(categories=["exploit"]) == set()
    assert shown(show=["watchlist"]) == {"the-record"}
    assert shown(min_score=101) == set()
    old = (NOW - timedelta(days=40)).astimezone().date().isoformat()
    dates = {"period": "custom", "from": old, "to": old}
    assert shown(**dates) == {"the-record"}
    assert shown(**dates, by_fetch_date=True) == set()


def test_what_the_panel_offers(db):
    assert "Memory corruption" in facets(db)["weakness"]
    assert {"Cisco", "cisco adaptive security appliance"} <= set(product_names(db))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("cisco attack", 1),
        ("italy OR krankenhäuser", 2),
        ("-italy", 2),
        ("NOT (italy OR cisco)", 1),
        ('"social media"', 1),
        ('"media social"', 0),
        ("italy AND", 1),
        ("OR italy )", 1),
        ("(((", 3),
        ("- \" ' *", 3),
        ("ital", 1),
        ("ital passes", 0),  # Only the last word may be unfinished.
    ],
)
def test_search_language(db, text, expected):
    # The story about Cisco has two items: the other one must not let it through.
    stories = find_stories(db, ItemFilter(text=text))
    assert len({s.cluster_id for s in stories}) == expected


def test_stats(db):
    set_notes(db, find_stories(db, ItemFilter())[0].id, "")
    stats = compute_stats(db, NOW)
    assert (stats.last_day, stats.last_week) == (1, 2)
    assert len(stats.trend) == 30
    assert sum(count for _, count in stats.trend) == 1
    assert stats.vendors == [("Cisco", 1)]
    assert [(c.id, c.items, c.in_kev) for c in stats.cves] == [("CVE-2026-1111", 2, True)]


def test_read_and_starred_stories(db):
    story = find_stories(db, ItemFilter())[0]
    set_read(db, story.cluster_id, True)
    assert len(found(db, unread_only=True)) == 2
    set_starred(db, story.id, True)
    assert found(db, starred_only=True) == [story.source_id]
    assert len(related_items(db, story.id)) == 1


def test_cvss_vectors_in_words():
    explained = dict(explain_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"))
    assert explained["Attack vector"] == "Network"
    assert explained["User interaction"] == "Required"
    assert explained["Availability"] == "None"
    assert explain_vector("") == []


def test_links_to_files_ask_first():
    for address in ("https://a.example/x/Setup.EXE", "https://a.example/poc.zip?raw=1"):
        assert is_download(QUrl(address))
    for address in ("https://a.example/", "https://a.example/news/cve-2026-1.html"):
        assert not is_download(QUrl(address))


def test_texts_from_outside_are_escaped(db):
    for source_id in ("the-register", "heise-security"):
        (item_id,) = db.connection.execute(
            "SELECT id FROM items WHERE source_id = ?", (source_id,)
        ).fetchone()
        for mode in Mode:
            html = render(load_details(db, item_id), mode, DARK, {})
            assert "<script" not in html
            assert "is <b>bad" not in html


@pytest.fixture
def window(db, bundled):
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    window = create_window(list(bundled.values()))
    window._opener.request = lambda *args, **kwargs: None  # Stay off the network.
    window._update_from = lambda selected: None
    window.show()
    window.activateWindow()  # Shortcuts only work in the active window.
    assert QTest.qWaitForWindowActive(window)
    yield window
    window.close()


def test_window(db, window):
    assert window._model.rowCount() == 3
    assert window._list.hasFocus()
    assert window._list.current_story() is None  # Nothing is opened by itself.
    QTest.keyClick(window, "J")
    story = window._list.current_story()
    assert story.others == 1
    assert "CVE-2026-1111" in window._detail._text.toPlainText()
    assert db.get_item(story.id)["is_read"]

    QTest.keyClick(window, "S")
    assert db.get_item(story.id)["is_starred"]
    QTest.keyClick(window, "U")
    assert not db.get_item(story.id)["is_read"]

    window._detail._notes.setPlainText("patch on Monday")
    QTest.keyClick(window, "J")  # Saves the notes of the previous story.
    assert db.get_item(story.id)["notes"] == "patch on Monday"

    selected = window._list.current_story().id
    window._search.setText("cisco")
    window.reload()
    assert window._model.rowCount() == 1
    window._search.setText("")
    window.reload()
    assert window._list.current_story().id == selected

    window.toggle_theme()
    assert window._db.get_setting("ui.theme") == "light"


def test_typing_in_the_search_box_is_not_a_shortcut(window):
    QTest.keyClick(window, "/")
    assert window._search.hasFocus()
    QTest.keyClicks(window._search, "js")
    assert window._search.text() == "js"
    assert window._list.current_story() is None


def test_saved_views_and_dashboard(window):
    window.show_stories({"levels": ["critical"], "product": "cisco", "cvss": [5, 10]}, "attack")
    assert window._model.rowCount() == 1
    state = window._filters.state()
    save_view(window._db, "Mine", {"filters": state, "text": "attack"})
    window.show_stories({})
    assert window._filters.state() == {}
    assert window._model.rowCount() == 3
    window._fill_views()
    window._views.actions()[0].trigger()
    assert window._filters.state() == state
    assert window._search.text() == "attack"

    window.show_page(1)
    assert window._dashboard._vendors.rows == [("Cisco", 1)]
    window._dashboard._vendors.clicked.emit(0)
    assert window._pages.currentIndex() == 0
    assert window._filters.state() == {"period": 30, "product": "Cisco"}


def test_closing_goes_to_the_tray(window):
    window.use_tray(Tray(QIcon(), paused=False, parent=window))
    window.close()
    assert not window.isVisible()
    assert not window._stopped
    window.toggle()
    assert window.isVisible()
    window._tray.critical_requested.emit()
    assert window._filters.state() == {"levels": ["critical"]}
    window.quit()
    assert window._stopped
