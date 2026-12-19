import httpx
import pytest

from cyberwatch import cli
from cyberwatch.core import http, paths
from cyberwatch.core.db import Database

FEED = (
    "<rss version='2.0'><channel><item><title>Alerte 漏洞</title>"
    "<link>https://example.org/a</link></item></channel></rss>"
).encode()


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Serve every request locally: krebs fails, the rest get one entry."""

    def handler(request):
        if request.url.host == "krebsonsecurity.com":
            return httpx.Response(404)
        return httpx.Response(200, content=FEED)

    real = httpx.AsyncClient
    monkeypatch.setattr(
        http.httpx,
        "AsyncClient",
        lambda **kw: real(**(kw | {"transport": httpx.MockTransport(handler)})),
    )


def test_dry_run_reports_and_stores_nothing(capsys):
    assert cli.main(["fetch", "--dry-run", "--source", "zataz", "--source", "krebs"]) == 0
    out = capsys.readouterr().out
    assert "2 sources: 1 ok, 1 error. 1 items." in out
    assert "HTTP 404" in out
    assert not paths.database_path().exists()


def test_fetch_stores_then_search_finds(capsys):
    assert cli.main(["fetch", "--source", "zataz"]) == 0
    assert "1 new, 1 stored" in capsys.readouterr().out
    with Database(paths.database_path()) as db:
        assert db.load_health()["zataz"].item_count == 1
    assert cli.main(["search", "alerte"]) == 0
    assert "Alerte 漏洞" in capsys.readouterr().out


def test_exit_code_when_everything_fails():
    assert cli.main(["fetch", "--dry-run", "--source", "krebs"]) == 1


ADVISORY = (
    "<rss version='2.0'><channel><item><title>Cisco ASA flaw CVE-2026-131524 exploited in the wild"
    "</title><link>https://www.zataz.com/a</link></item></channel></rss>"
).encode()


def test_process_top_and_cve(capsys, monkeypatch):
    monkeypatch.setitem(globals(), "FEED", ADVISORY)
    cli.main(["fetch", "--source", "zataz", "--no-enrich"])
    assert "NVD" not in capsys.readouterr().out
    assert cli.main(["process", "--no-enrich"]) == 0
    assert "1 items processed" in capsys.readouterr().out

    assert cli.main(["top", "--why"]) == 0
    out = capsys.readouterr().out
    assert "Cisco ASA flaw" in out and "Actively exploited | zataz | CVE-2026-131524" in out
    assert "Exploitation" in out
    assert cli.main(["top", "--level", "info"]) == 0
    assert "Nothing to show" in capsys.readouterr().out

    assert cli.main(["cve", "cve-2026-131524"]) == 0
    assert "zataz: Cisco ASA flaw" in capsys.readouterr().out
    assert cli.main(["cve", "CVE-2020-1"]) == 1


def test_enrichment_errors_are_reported(capsys):
    # The simulated server answers RSS to everything.
    assert cli.main(["process"]) == 1
    assert "ERROR  CISA KEV" in capsys.readouterr().out


def test_watchlist(capsys):
    cli.main(["fetch", "--source", "zataz", "--no-enrich"])
    cli.main(["watchlist", "add", "Cisco", "Alerte"])
    capsys.readouterr()
    cli.main(["watchlist", "remove", "cisco"])
    assert capsys.readouterr().out == "Alerte\n"
    cli.main(["top", "--why"])
    assert "Watchlist" in capsys.readouterr().out


def test_broken_rule_file_is_reported_and_ignored(capsys):
    paths.config_dir().mkdir(parents=True, exist_ok=True)
    (paths.config_dir() / "scoring.yaml").write_text("levels: {critical: high}", "utf-8")
    assert cli.main(["process", "--no-enrich"]) == 0
    assert "Rule file ignored: scoring.yaml" in capsys.readouterr().err


def test_unknown_source():
    with pytest.raises(SystemExit, match="Unknown source: nope"):
        cli.main(["fetch", "--source", "nope"])


def test_sources_lists_notes(capsys):
    assert cli.main(["sources"]) == 0
    out = capsys.readouterr().out
    assert "OFF freebuf" in out and "answers 405" in out


def test_show(capsys):
    cli.main(["fetch", "--source", "zataz", "--no-enrich"])
    with Database(paths.database_path()) as db:
        [item] = db.search("alerte")
    capsys.readouterr()
    assert cli.main(["show", item["id"][:8], "--original"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("Alerte 漏洞\nhttps://example.org/a")
    assert "No translation from 'fr' is installed" in captured.err
    assert cli.main(["show", "zzz"]) == 1


def test_models_refuses_a_wrong_download(capsys):
    assert cli.main(["models"]) == 0
    assert capsys.readouterr().out.count("not installed") == 3
    assert cli.main(["models", "install"]) == 1
    assert "not the expected one" in capsys.readouterr().err
