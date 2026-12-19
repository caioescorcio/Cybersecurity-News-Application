"""Parsers of enrichment data, on trimmed real responses, and the enricher."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest

from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.db import Database
from cyberwatch.core.enrich import Enricher, nvd_min_interval
from cyberwatch.core.http import HttpFetcher
from cyberwatch.core.models import Analysis, FetchResult, FetchStatus, ItemType, RawItem
from cyberwatch.sources import SourceError, cisa_kev, epss, exploits, nvd
from tests.conftest import FIXTURES

NOW = datetime(2026, 12, 19, 12, tzinfo=UTC)
CISCO = "CVE-2026-131524"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_parse_nvd():
    [cisco, qt], total = nvd.parse_nvd(fixture("nvd_lookup.json"))
    assert total == 2
    assert cisco.id == CISCO
    assert cisco.cvss3_score == 10.0
    assert cisco.cvss3_vector.startswith("CVSS:3.1/AV:N")
    assert cisco.cwes == ["CWE-122"]
    assert cisco.ssvc_exploitation == "active"
    # From the CPE configuration, without repeating each version.
    assert cisco.products[0] == ("cisco", "adaptive security appliance software")
    assert len(cisco.products) == len(set(cisco.products))
    assert cisco.published_at == datetime(2026, 12, 16, 17, 17, 53, 93000, UTC)
    # Without a configuration, from the vendor's own statement.
    assert qt.products[0][0] == "Qt"
    assert qt.cvss3_score is None and qt.cvss4_score is not None


def test_nvd_prefers_its_own_score_and_ignores_rejected_cves():
    def metric(kind, source, score):
        return {"type": kind, "source": source, "cvssData": {"baseScore": score}}

    cve = {
        "id": "CVE-2026-1",
        "sourceIdentifier": "cna",
        "metrics": {"cvssMetricV31": [metric("Secondary", "x", 1), metric("Secondary", "cna", 5)]},
    }

    def score(cve):
        content = json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": cve}]})
        return nvd.parse_nvd(content.encode())[0][0].cvss3_score

    assert score(cve) == 5
    cve["metrics"]["cvssMetricV31"].append(metric("Primary", "nvd", 9))
    assert score(cve) == 9
    assert score(cve | {"vulnStatus": "Rejected"}) is None


def test_parse_kev():
    entries = cisa_kev.parse_kev(fixture("kev.json"))
    assert entries[0].cve_id == "CVE-2026-152070"
    assert entries[0].added_at == datetime(2026, 12, 18, tzinfo=UTC)
    assert entries[0].ransomware is False


def test_parse_epss():
    scores = {s.cve_id: s for s in epss.parse_epss(fixture("epss.json"))}
    assert scores[CISCO].probability == pytest.approx(0.09849)
    assert scores[CISCO].percentile == pytest.approx(0.95783)


def test_parse_exploit_indexes():
    edb = exploits.parse_exploitdb(fixture("exploitdb.csv"))
    # One entry with two CVEs; the one without any is left out.
    assert [(e.ref, e.cve_id) for e in edb] == [
        ("1046", "CVE-2005-2236"),
        ("1046", "CVE-2005-2232"),
    ]
    assert edb[0].url == "https://www.exploit-db.com/exploits/1046"

    # The fixture also has an auxiliary module, which is not an exploit.
    modules = exploits.parse_metasploit(fixture("metasploit.json"))
    assert {m.ref for m in modules} == {"exploit/windows/iis/iis_nemesiis"}
    assert "CVE-2026-142748" in {m.cve_id for m in modules}

    repos = exploits.parse_github_poc(fixture("github_poc.json"))
    assert repos[-1].cve_id == CISCO
    assert repos[-1].url.endswith(f"/2026/{CISCO}.json")
    assert not any(r.verified for r in repos)


@pytest.mark.parametrize(
    "parse",
    [
        nvd.parse_nvd,
        cisa_kev.parse_kev,
        epss.parse_epss,
        exploits.parse_exploitdb,
        exploits.parse_metasploit,
        exploits.parse_github_poc,
    ],
)
@pytest.mark.parametrize("content", [b"", b"<html>blocked</html>", b"[1]", b'{"a": 1}'])
def test_unexpected_documents(parse, content):
    with pytest.raises(SourceError):
        parse(content)


class Server:
    """Simulates every enrichment API."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.broken: set[str] = set()

    def __call__(self, request):
        self.requests.append(request)
        url = str(request.url)
        query = parse_qs(request.url.query.decode())
        if any(part in url for part in self.broken):
            return httpx.Response(403)
        if "lastModStartDate" in query:
            return self.nvd(["CVE-2026-9499"])
        if "cveIds" in query:
            return self.nvd(query["cveIds"][0].split(","))
        if "epss" in url:
            return httpx.Response(200, content=fixture("epss.json"))
        for part, name in (
            ("known_exploited", "kev.json"),
            ("files_exploits", "exploitdb.csv"),
            ("modules_metadata", "metasploit.json"),
            ("master:2026", "github_poc.json"),
        ):
            if part in url:
                if request.headers.get("If-None-Match") == '"1"':
                    return httpx.Response(304)
                return httpx.Response(200, content=fixture(name), headers={"ETag": '"1"'})
        return httpx.Response(404)

    @staticmethod
    def nvd(ids):
        document = json.loads(fixture("nvd_lookup.json"))
        found = [v for v in document["vulnerabilities"] if v["cve"]["id"] in ids]
        return httpx.Response(200, json={"totalResults": len(found), "vulnerabilities": found})

    def count(self, part):
        return sum(part in str(r.url) for r in self.requests)


@pytest.fixture
def db(tmp_path):
    with Database(tmp_path / "test.db") as database:
        yield database


@pytest.fixture
def server():
    return Server()


@pytest.fixture
def track(db, make_source):
    """Store an item about the given CVEs."""

    def run(*cves, url="https://example.org/a", source_id="test"):
        raw = RawItem(title="t", url=url)
        source = make_source(id=source_id)
        db.save_result(
            FetchResult(source=source, status=FetchStatus.OK, started_at=NOW, items=[raw])
        )
        [row] = [r for r in db.items_to_analyze(source_id, "f") if r["url"] == url]
        analysis = Analysis(item_type=ItemType.VULNERABILITY, primary_cves=cves)
        db.save_analyses({row["id"]: analysis}, "f")
        return row["id"]

    return run


@pytest.fixture
def enrich(db, server):
    def run(now=NOW, **kwargs):
        async def main():
            transport = httpx.MockTransport(server)
            async with HttpFetcher(transport=transport, backoff_seconds=0) as http:
                return await Enricher(CveStore(db), http, now=now, **kwargs).run()

        return {r.name: r for r in asyncio.run(main())}

    return run


def test_enrichment(db, server, track, enrich):
    track(CISCO, "CVE-2026-152070", "CVE-2026-9499", "CVE-2026-142748")
    reports = enrich()
    assert [r.name for r in reports.values() if not r.ok] == ["GitHub PoC 2025", "GitHub PoC 2024"]

    facts = CveStore(db).facts()
    assert facts[CISCO].cvss == 10.0
    assert facts[CISCO].epss == pytest.approx(0.09849)
    assert facts[CISCO].ssvc_exploitation == "active"
    assert facts[CISCO].exploit_origins == {"github"}
    assert facts["CVE-2026-152070"].in_kev and not facts[CISCO].in_kev
    assert facts["CVE-2026-142748"].exploit_origins == {"metasploit"}
    # Only CVE 4 is available: the highest version present is used.
    assert facts["CVE-2026-9499"].cvss is not None
    # It came with the list of changes, so it was not looked up again.
    [lookup] = [r for r in server.requests if "cveIds" in str(r.url)]
    assert "CVE-2026-9499" not in str(lookup.url)


def test_nothing_is_repeated_too_soon(server, track, enrich):
    track(CISCO)
    enrich()
    before = len(server.requests)
    enrich(now=NOW + timedelta(minutes=30))
    # Except for the two indexes that failed.
    assert len(server.requests) == before + 2


def test_unchanged_indexes_are_kept(db, track, enrich):
    track(CISCO)
    enrich()
    reports = enrich(now=NOW + timedelta(days=2))
    assert reports["CISA KEV"].detail == "unchanged"
    assert reports["Metasploit"].detail == "unchanged"
    assert CveStore(db).exploits(CISCO)


def test_unknown_cves_are_retried_later(server, track, enrich):
    track("CVE-2026-5555")
    assert enrich()["NVD lookups"].detail == "0 of 1 found"
    assert enrich(now=NOW + timedelta(hours=1))["NVD lookups"].detail == "up to date"
    enrich(now=NOW + timedelta(hours=13))
    assert server.count("cveIds") == 2


def test_after_a_long_pause_everything_is_looked_up_again(server, track, enrich):
    track(CISCO)
    enrich()
    reports = enrich(now=NOW + timedelta(days=30))
    assert server.count("lastModStartDate") == 1
    assert reports["NVD lookups"].detail == "1 of 1 found"


def test_failures_are_isolated_and_keep_old_data(db, server, track, enrich):
    track(CISCO)
    enrich()
    server.broken = {"known_exploited", "services.nvd"}
    reports = enrich(now=NOW + timedelta(days=1, hours=1))
    assert not reports["CISA KEV"].ok and not reports["NVD changes"].ok
    assert reports["EPSS"].ok
    assert CveStore(db).get("CVE-2026-152070")["kev_added"] is not None
    assert CveStore(db).get(CISCO)["cvss3_score"] == 10.0


def test_an_empty_index_does_not_erase_the_previous_one(db, server, track, enrich, monkeypatch):
    track("CVE-2026-152070")
    enrich()
    monkeypatch.setattr(cisa_kev, "parse_kev", lambda content: [])
    db.connection.execute("UPDATE sync_state SET etag = NULL")
    report = enrich(now=NOW + timedelta(days=1))["CISA KEV"]
    assert not report.ok and "empty" in report.detail
    assert CveStore(db).facts()["CVE-2026-152070"].in_kev


def test_api_key_is_only_sent_to_nvd(server, track, enrich):
    track(CISCO)
    enrich(nvd_api_key="secret")
    with_key = {r.url.host for r in server.requests if "apiKey" in r.headers}
    assert with_key == {"services.nvd.nist.gov"}
    assert nvd_min_interval("secret") != nvd_min_interval(None)


def test_exploitdb_items_get_their_cves(db, server, track, enrich):
    item_id = track(url="https://www.exploit-db.com/exploits/1046", source_id="exploit-db")
    enrich()
    primary, _ = db.cves_by_item()
    assert sorted(primary[item_id]) == ["CVE-2005-2232", "CVE-2005-2236"]
    assert len(db.search("CVE-2005-2236")) == 1


def test_requests_to_limited_hosts_are_spaced(monkeypatch):
    starts = []

    async def handler(request):
        starts.append(asyncio.get_running_loop().time())
        return httpx.Response(200)

    async def main():
        transport = httpx.MockTransport(handler)
        async with HttpFetcher(transport=transport, min_interval={"slow.example": 0.05}) as http:
            await asyncio.gather(*(http.get("https://slow.example/") for _ in range(4)))

    asyncio.run(main())
    gaps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
    assert min(gaps) >= 0.03  # Timers are coarse on Windows.
