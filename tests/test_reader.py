import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from cyberwatch.core.article import ArticleError, ArticleFetcher
from cyberwatch.core.db import Database
from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.models import FetchResult, FetchStatus, RawItem
from cyberwatch.core.pipeline import Pipeline
from cyberwatch.core.reader import Reader
from cyberwatch.core.rules import bundled_rules

NOW = datetime.now(UTC)
PARAGRAPH = "The vendor fixed CVE-2026-1111, a flaw that lets attackers take over the gateway. "
PAGE = (
    "<html><body><nav>Menu Home About</nav><article><h1>Title</h1>"
    + "".join(f"<p>{PARAGRAPH}Paragraph number {i} has more to say about it.</p>" for i in range(8))
    + "</article></body></html>"
)


class Web:
    """A simulated web, as a mapping of URLs to responses."""

    def __init__(self, pages=None):
        self.pages = pages or {}
        self.requests = []

    def __call__(self, request):
        self.requests.append(str(request.url))
        answer = self.pages.get(str(request.url), 404)
        if isinstance(answer, int):
            return httpx.Response(answer)
        return httpx.Response(200, html=answer)


@contextlib.asynccontextmanager
async def fetcher(web):
    async with HttpFetcher(transport=httpx.MockTransport(web), backoff_seconds=0) as http:
        yield ArticleFetcher(http)


def read(web, url):
    async def main():
        async with fetcher(web) as articles:
            return await articles.fetch(url)

    return asyncio.run(main())


def test_article_is_extracted():
    text = read(Web({"https://a.example/1": PAGE}), "https://a.example/1")
    assert "Paragraph number 7" in text and "Menu" not in text
    assert len(text.splitlines()) >= 8


@pytest.mark.parametrize(
    ("robots", "allowed"),
    [
        ("User-agent: *\nDisallow: /private/", True),
        ("User-agent: *\nDisallow: /", False),
        ("User-agent: CyberWatch\nDisallow: /\n\nUser-agent: *\nAllow: /", False),
        (404, True),
        (403, True),
        # Nothing is known about what the site allows.
        (503, False),
    ],
)
def test_robots_txt_is_honoured(robots, allowed):
    web = Web({"https://a.example/robots.txt": robots, "https://a.example/1": PAGE})
    with contextlib.nullcontext() if allowed else pytest.raises(ArticleError, match="robots"):
        read(web, "https://a.example/1")
    assert ("https://a.example/1" in web.requests) == allowed


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1/x", "http://192.168.0.1/x", "http://localhost/x", "http://router.local/x",
     "http://[::1]/x"],
)  # fmt: skip
def test_the_local_network_is_out_of_reach(url):
    web = Web()
    with pytest.raises(ArticleError, match="public"):
        read(web, url)
    assert web.requests == []


def test_old_links_are_read_over_https():
    web = Web({"https://a.example/1": PAGE})
    assert "Paragraph number 7" in read(web, "http://a.example/1")
    assert all(url.startswith("https:") for url in web.requests)


def test_a_page_that_breaks_the_extraction(monkeypatch):
    def broken(*_, **__):
        raise RuntimeError("unexpected")

    monkeypatch.setattr("trafilatura.extract", broken)
    with pytest.raises(ArticleError, match="understood"):
        read(Web({"https://a.example/1": PAGE}), "https://a.example/1")


def test_pages_without_an_article():
    web = Web({"https://a.example/1": "<html><body><p>Accept cookies?</p></body></html>"})
    with pytest.raises(ArticleError, match="no article"):
        read(web, "https://a.example/1")
    with pytest.raises(ArticleError, match="404"):
        read(web, "https://a.example/2")


def test_crawl_delay():
    web = Web({"https://a.example/robots.txt": "User-agent: *\nCrawl-delay: 7"})

    async def main():
        async with fetcher(web) as articles:
            return await articles.delay("https://a.example/1"), await articles.delay(
                "https://b.example/1"
            )

    assert asyncio.run(main()) == (7, 1)


class FakeTranslator:
    """Puts "EN:" before everything."""

    def __init__(self, name="fake", languages=("fr", "de", "zh")):
        self.name, self.languages, self.calls = name, frozenset(languages), []

    def translate(self, texts, language):
        self.calls.append(list(texts))
        return [f"EN:{t}" if t else "" for t in texts]


@pytest.fixture
def db(tmp_path):
    with Database(tmp_path / "test.db") as database:
        yield database


@pytest.fixture
def app(db, bundled):
    """Stores items and runs the reader on them."""
    pipeline = Pipeline(db, bundled_rules(), bundled.values())

    def store(source_id, title, url, age_days=0, **fields):
        published = NOW - timedelta(days=age_days)
        raw = RawItem(title=title, url=url, published_at=published, **fields)
        db.save_result(
            FetchResult(source=bundled[source_id], status=FetchStatus.OK, started_at=NOW, items=[raw])
        )
        return db.connection.execute("SELECT id FROM items WHERE url = ?", (url,)).fetchone()[0]

    def run(action, web=None, translator=None, now=NOW):
        async def main():
            async with fetcher(web or Web()) as articles:
                reader = Reader(
                    db,
                    bundled.values(),
                    articles=articles if web else None,
                    translator=translator,
                    now=now,
                )
                return await action(reader)

        return asyncio.run(main())

    return SimpleNamespace(store=store, run=run, pipeline=pipeline)


def test_advisory_pages_reveal_their_cves(db, app):
    url = "https://www.cert.ssi.gouv.fr/avis/1/"
    item = app.store("cert-fr", "Vulnérabilité dans Acme", url)
    old = app.store("cert-fr", "Vulnérabilité dans Foo", url + "old", age_days=30)
    web = Web({url: PAGE})
    app.run(lambda reader: app.pipeline.run(None, reader=reader), web)
    primary, _ = db.cves_by_item()
    assert primary[item] == ["CVE-2026-1111"]
    assert old not in primary and url + "old" not in web.requests
    # Nothing is asked twice.
    count = len(web.requests)
    app.run(lambda reader: app.pipeline.run(None, reader=reader), web)
    assert len(web.requests) == count


def test_exploit_pages_are_never_opened(app):
    web = Web({"https://www.exploit-db.com/exploits/1": PAGE})
    item = app.store("exploit-db", "Acme RCE", "https://www.exploit-db.com/exploits/1")
    assert app.run(lambda r: r.open(item), web).row["full_text"] == ""
    disabled = app.store("dark-reading", "Title", "https://www.darkreading.com/1")
    app.run(lambda r: r.open(disabled), web)
    assert web.requests == []


def test_translation_in_the_background(db, app):
    french = app.store("zataz", "Un titre", "https://www.zataz.com/1", summary="Un résumé")
    app.store("boletimsec", "Um título", "https://boletimsec.com.br/1")
    app.store("krebs", "A title", "https://krebsonsecurity.com/1")
    translator = FakeTranslator()
    report = app.run(lambda r: r.translate_pending(), translator=translator)
    assert report.detail == "1 items translated"
    row = db.get_item(french)
    assert (row["title_en"], row["summary_en"]) == ("EN:Un titre", "EN:Un résumé")
    # Portuguese and English are never translated.
    assert translator.calls == [["Un titre", "Un résumé"]]
    assert len(db.search("résumé")) == 1

    assert app.run(lambda r: r.translate_pending(), translator=translator).detail == "up to date"
    # Another glossary or engine: all over again.
    newer = FakeTranslator("newer")
    assert app.run(lambda r: r.translate_pending(), translator=newer).detail != "up to date"
    # So does a revised text.
    app.store("zataz", "Un autre titre", "https://www.zataz.com/1", summary="Un résumé")
    assert db.get_item(french)["title_en"] is None
    app.run(lambda r: r.translate_pending(), translator=newer)
    assert db.get_item(french)["title_en"] == "EN:Un autre titre"


def test_without_models(app):
    app.store("zataz", "Un titre", "https://www.zataz.com/1")
    report = app.run(lambda r: r.translate_pending(), translator=FakeTranslator(languages=()))
    assert report.ok and "no translation model" in report.detail


def test_translated_titles_join_stories_across_languages(db, app):
    app.store("zataz", "Acme Gateway breach exposes customers", "https://www.zataz.com/1")
    app.store("krebs", "EN:Acme Gateway breach exposes customers", "https://krebsonsecurity.com/1")
    app.run(lambda r: app.pipeline.run(None, reader=r), translator=FakeTranslator())
    assert len(db.connection.execute("SELECT DISTINCT cluster_id FROM items").fetchall()) == 1


def test_open_reads_translates_and_summarizes(db, app):
    url = "https://www.zataz.com/1"
    item = app.store("zataz", "Un titre", url, summary="Court.")
    web, translator = Web({url: PAGE}), FakeTranslator()
    opened = app.run(lambda r: r.open(item), web, translator)
    assert opened.problems == []
    assert opened.row["title_en"] == "EN:Un titre"
    assert opened.row["digest"].startswith("EN:The vendor fixed CVE-2026-1111")
    assert "Paragraph number 7" in opened.row["full_text"]
    assert opened.row["full_text_en"] is None  # Slow, so only when asked for.

    opened = app.run(lambda r: r.open(item, translate_full=True), web, translator)
    assert opened.row["full_text_en"].startswith("EN:")
    requests, calls = len(web.requests), len(translator.calls)
    app.run(lambda r: r.open(item, translate_full=True), web, translator)
    assert (len(web.requests), len(translator.calls)) == (requests, calls)


def test_open_survives_failures(app):
    url = "https://www.zataz.com/1"
    item = app.store("zataz", "Un titre", url, summary="Un résumé.")
    web = Web({url: 403})
    opened = app.run(lambda r: r.open(item), web)
    assert opened.row["digest"] == "Un résumé."
    assert any("403" in p for p in opened.problems)
    assert any("No translation" in p for p in opened.problems)
    # The page is tried again later, but not right away.
    count = len(web.requests)
    app.run(lambda r: r.open(item), web)
    assert len(web.requests) == count
    web.pages[url] = PAGE
    later = NOW + timedelta(hours=2)
    assert app.run(lambda r: r.open(item), web, now=later).row["article_error"] == ""


def test_a_shorter_page_does_not_replace_the_feed(db, app):
    url = "https://www.zataz.com/1"
    item = app.store("zataz", "Un titre", url, content="Texte complet. " * 90)
    long_page = len(read(Web({url: PAGE}), url))
    assert len(db.get_item(item)["full_text"]) > long_page
    app.run(lambda r: r.open(item), Web({url: PAGE}))
    assert db.get_item(item)["full_text"].startswith("Texte complet.")


def test_open_unknown_item(app):
    with pytest.raises(KeyError):
        app.run(lambda r: r.open("nope"))
