"""Sources without a feed, read from pages saved on 2026-12-19."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from cyberwatch.core.article import plain_article
from cyberwatch.core.config import ConfigError
from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.models import FetchStatus
from cyberwatch.sources import SourceError, create_source
from cyberwatch.sources.html import find_date

FIXTURES = Path(__file__).parent / "fixtures"
SELECTORS = {"item": "li", "title": "a"}
PAGE = b"<ul><li><a href='/1'>First</a></li><li>No link</li><li><a href='/2'>Second</a></li></ul>"


@pytest.mark.parametrize(
    ("source_id", "filename", "count", "title", "url", "date"),
    [
        (
            "ctir-gov-alerts",
            "ctir_alertas.html",
            20,
            "ALERTA 127/2026: Vulnerabilidade crítica que afeta o Portal and DXP",
            "https://www.gov.br/gsi/pt-br/assuntos/ctir/alertas/2026/alerta-127-2026",
            datetime(2026, 12, 18, 15, 22, tzinfo=UTC),
        ),
        (
            "cais-rnp",
            "cais_rnp.html",
            10,
            "CAIS-Alerta 11/12/2026: Exploração ativa de falha no ASP.NET em servidores IIS "
            "e exposição de informações no HTTP.sys",
            "https://plataforma.rnp.br/arquivos/documents/",
            datetime(2026, 12, 11, 3, tzinfo=UTC),
        ),
        (
            "cncert-vulnerabilities",
            "cncert_ldtb.html",
            15,
            "关于Microsoft .NET Framework存在远程代码执行漏洞的安全公告",
            "https://www.cert.org.cn/portal/yjtb/ldtb/2026/12/05e597f2f917428bb9e900d7f7e954a6.htm",
            datetime(2026, 12, 10, 16, tzinfo=UTC),
        ),
        (
            "cisc-gov-br",
            "cisc_search.json",
            21,
            "Vulnerabilidade crítica de execução remota de código no Microsoft IIS e ASP.",
            "https://www.gov.br/cisc/pt-br/alertas-de-ciberseguranca/vulnerabilidade-critica-de-"
            "execucao-remota-de-codigo-no-microsoft-iis-e-asp",
            datetime(2026, 12, 10, 17, 35, 52, tzinfo=UTC),
        ),
    ],
)
def test_lists(parse_fixture, source_id, filename, count, title, url, date):
    items = parse_fixture(source_id, filename)
    assert len(items) == count
    assert all(item.published_at for item in items)
    assert items[0].title == title
    assert items[0].url.startswith(url)
    assert items[0].published_at == date


@pytest.mark.parametrize(
    ("text", "date_format", "expected"),
    [
        ("modificação 18/12/2026 12h22", "%d/%m/%Y %Hh%M", datetime(2026, 12, 18, 12, 22)),
        ("99/99/2026, then 1/2/2026", "%d/%m/%Y", datetime(2026, 2, 1)),
        ("2026年12月8日", "%Y年%m月%d日", datetime(2026, 12, 8)),
        ("CNVD-2026-50953", "%Y-%m-%d", None),
        ("", "%Y-%m-%d", None),
    ],
)
def test_dates(text, date_format, expected):
    assert find_date(text, date_format, "UTC") == (expected and expected.replace(tzinfo=UTC))


def test_a_redesigned_page_is_an_error(make_source):
    source = create_source(make_source(type="html", selectors=SELECTORS))
    assert [i.title for i in source.parse(PAGE, "https://example.org/")] == ["First", "Second"]
    with pytest.raises(SourceError, match="design may have changed"):
        source.parse(b"<p>Welcome to our new site</p>", "https://example.org/")


@pytest.mark.parametrize(
    "selectors",
    [
        {},
        {"item": "li"},
        {**SELECTORS, "colour": "b"},
        {**SELECTORS, "item": "li["},
        {**SELECTORS, "date": "time"},
        {**SELECTORS, "date": "time", "date_format": "%Q"},
    ],
)
def test_wrong_selectors_are_reported(make_source, selectors):
    with pytest.raises(ConfigError):
        make_source(type="html", selectors=selectors)


def fetch(config, answer):
    """Fetch a source from a pretended site. Returns the result and the paths requested."""
    paths = []

    def handle(request):
        paths.append(request.url.path)
        return answer(request.url.path)

    async def run():
        transport = httpx.MockTransport(handle)
        async with HttpFetcher(transport=transport, backoff_seconds=0) as http:
            http.slow_down = lambda *_: None
            return await create_source(config).fetch(http)

    return asyncio.run(run()), paths


@pytest.mark.parametrize(
    ("robots", "allowed"),
    [
        (httpx.Response(200, text="User-agent: *\nDisallow: /private"), True),
        (httpx.Response(200, text="User-agent: *\nDisallow: /feed"), False),
        (httpx.Response(404), True),
        (httpx.Response(503), False),
    ],
)
def test_scraped_pages_respect_robots_txt(make_source, robots, allowed):
    config = make_source(type="html", selectors=SELECTORS)
    result, paths = fetch(
        config, lambda path: robots if path == "/robots.txt" else httpx.Response(200, content=PAGE)
    )
    assert (result.status is FetchStatus.OK) == allowed
    assert ("/feed" in paths) == allowed
    if not allowed:
        assert "robots" in result.error


def test_last_year_is_used_until_the_new_page_exists(make_source):
    year = datetime.now(UTC).year
    config = make_source(
        type="html", selectors=SELECTORS, url="https://example.org/alerts/{year}"
    )

    def answer(path):
        found = path == f"/alerts/{year - 1}"
        return httpx.Response(200, content=PAGE) if found else httpx.Response(404)

    result, paths = fetch(config, answer)
    assert result.status is FetchStatus.OK
    assert paths[1:] == [f"/alerts/{year}", f"/alerts/{year - 1}"]

    result, _ = fetch(config, lambda path: httpx.Response(404))
    assert result.status is FetchStatus.ERROR


def test_signed_text_files_are_articles():
    text = plain_article((FIXTURES / "cais_alert.txt").read_bytes())
    assert text.startswith("CAIS-Alerta 25/11/2026: Vulnerabilidade crítica CVE-2026-90436")
    assert "BEGIN PGP" not in text
    assert "Hash: SHA256" not in text
    assert "\n- Produto: Apache Axis" in text
    assert plain_article("- a list\r\n\r\n- não".encode("cp1252")) == "- a list\n- não"
