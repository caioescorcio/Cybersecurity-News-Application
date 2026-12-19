"""The HTTP layer and the refresh engine, against a simulated server."""

import asyncio
from datetime import UTC, datetime

import httpx
import pytest

from cyberwatch.core import http as http_module
from cyberwatch.core.http import HttpError, HttpFetcher
from cyberwatch.core.models import CacheValidators, FetchStatus
from cyberwatch.core.refresh import refresh
from cyberwatch.sources.base import expand_url


def feed(*entries: tuple[str, str, str]) -> bytes:
    """Build an RSS document from (title, link, date) tuples."""
    items = "".join(
        f"<item><title>{t}</title><link>{link}</link><pubDate>{d}</pubDate></item>"
        for t, link, d in entries
    )
    return f"<rss version='2.0'><channel>{items}</channel></rss>".encode()


ONE = feed(("A", "https://example.org/a", "Fri, 18 Dec 2026 10:00:00 GMT"))


def run(handler, *sources, **kwargs):
    async def main():
        transport = httpx.MockTransport(handler)
        async with HttpFetcher(transport=transport, backoff_seconds=0) as fetcher:
            return await refresh(sources, http=fetcher, **kwargs)

    return asyncio.run(main())


def test_transient_errors_are_retried(make_source):
    answers = iter([httpx.Response(503), httpx.ConnectError("reset"), httpx.Response(200, content=ONE)])

    def handler(request):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    [result] = run(handler, make_source())
    assert result.status is FetchStatus.OK
    assert [i.title for i in result.items] == ["A"]


@pytest.mark.parametrize(("status", "expected_calls"), [(500, 3), (403, 1), (404, 1)])
def test_only_transient_statuses_are_retried(make_source, status, expected_calls):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(status)

    [result] = run(handler, make_source())
    assert result.status is FetchStatus.ERROR
    assert result.http_status == status
    assert f"HTTP {status}" in result.error
    assert len(calls) == expected_calls


def test_long_retry_after_is_not_waited_for(make_source):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(429, headers={"Retry-After": "3600"})

    [result] = run(handler, make_source())
    assert "rate limited" in result.error
    assert len(calls) == 1


def test_timeout_bounds_the_whole_attempt(make_source):
    async def handler(request):
        await asyncio.sleep(30)

    [result] = run(handler, make_source(timeout_seconds=0.05))
    assert result.status is FetchStatus.ERROR
    assert "no answer within" in result.error


def test_oversized_bodies_are_refused(monkeypatch):
    monkeypatch.setattr(http_module, "MAX_BODY_BYTES", 10)

    async def main():
        transport = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 11))
        async with HttpFetcher(transport=transport) as fetcher:
            await fetcher.get("https://example.org/")

    with pytest.raises(HttpError, match="exceeds"):
        asyncio.run(main())


def test_failures_are_isolated(make_source, monkeypatch):
    good = make_source(id="good", url="https://good.example/")
    broken = make_source(id="broken", url="https://broken.example/")
    selectors = {"item": "li", "title": "a"}
    html = make_source(id="redesigned", type="html", selectors=selectors)
    seen = []

    def handler(request):
        if request.url.host == "broken.example":
            return httpx.Response(200, content=b"<html>maintenance</html>")
        return httpx.Response(200, content=ONE)

    results = run(handler, broken, html, good, on_result=lambda r: seen.append(r.source.id))
    assert [r.status for r in results] == ["error", "error", "ok"]
    assert "nothing was found in the page" in results[1].error
    assert sorted(seen) == ["broken", "good", "redesigned"]


def test_conditional_requests(make_source):
    def handler(request):
        if request.headers.get("If-None-Match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, content=ONE, headers={"ETag": '"v1"'})

    source = make_source()
    [first] = run(handler, source)
    assert first.validators.etag == '"v1"'

    [second] = run(handler, source, validators={"test": first.validators})
    assert second.status is FetchStatus.NOT_MODIFIED

    # Editing the source must bypass the cache, or the change would not show.
    edited = make_source(include_pattern="nothing matches this")
    [third] = run(handler, edited, validators={"test": first.validators})
    assert third.status is FetchStatus.OK
    assert third.items == [] and third.total_entries == 1


def test_stale_validators_are_not_sent(make_source):
    def handler(request):
        assert "If-None-Match" not in request.headers
        return httpx.Response(200, content=ONE)

    old = CacheValidators(fingerprint="other", etag='"v0"')
    [result] = run(handler, make_source(), validators={"test": old})
    assert result.status is FetchStatus.OK


def test_permanent_moves_are_reported(make_source):
    def handler(request):
        if request.url.path == "/feed":
            return httpx.Response(301, headers={"Location": "https://example.org/new"})
        return httpx.Response(200, content=ONE)

    [result] = run(handler, make_source())
    assert result.warnings == ["moved permanently to https://example.org/new"]


def test_newest_entries_survive_sorting_merging_and_truncation(make_source):
    content = feed(
        ("Oldest", "https://example.org/1", "Fri, 24 Jul 2015 00:00:00 GMT"),
        ("Revised, first version", "https://example.org/2", "Mon, 07 Dec 2026 00:00:00 GMT"),
        ("Revised, last version", "https://example.org/2", "Wed, 09 Dec 2026 00:00:00 GMT"),
        ("Undated", "https://example.org/3", ""),
        ("Newest", "https://example.org/4", "Fri, 18 Dec 2026 00:00:00 GMT"),
    )
    [result] = run(lambda r: httpx.Response(200, content=content), make_source(max_items=2))
    assert [i.title for i in result.items] == ["Newest", "Revised, last version"]
    assert result.total_entries == 5
    assert result.newest == datetime(2026, 12, 18, tzinfo=UTC)


def test_identity_separates_entries_sharing_a_link(make_source):
    content = feed(("ZDI-1", "https://example.org/", ""), ("ZDI-2", "https://example.org/", ""))
    handler = lambda r: httpx.Response(200, content=content)  # noqa: E731
    assert len(run(handler, make_source())[0].items) == 1
    assert len(run(handler, make_source(identity="title"))[0].items) == 2


def test_include_pattern_ignores_passing_mentions(make_source):
    lead, tail = "About storage. " * 30, "It also improves security."
    content = (
        "<rss version='2.0'><channel>"
        f"<item><title>Disks</title><link>https://example.org/1</link><description>{lead}{tail}</description></item>"
        "<item><title>SECURITY flaw</title><link>https://example.org/2</link></item>"
        "</channel></rss>"
    ).encode()
    [result] = run(
        lambda r: httpx.Response(200, content=content), make_source(include_pattern="security")
    )
    assert [i.title for i in result.items] == ["SECURITY flaw"]


def test_expand_url():
    now = datetime(2026, 1, 1, 12, tzinfo=UTC)
    assert expand_url("https://e.org/{year}?a={utc_minus_2d}&b={utc_now}&c={x}", now) == (
        "https://e.org/2026?a=2025-12-30T12:00:00Z&b=2026-01-01T12:00:00Z&c={x}"
    )


@pytest.mark.parametrize(
    "content",
    [
        b"MZ\x90\x00" + b"\x00" * 2000,
        b"\x7fELF\x02\x01" + b"\x00" * 60,
        b"PK\x03\x04\x14\x00\x00\x00",
        b"%PDF-1.7\n%text only",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 16,
        b"Looks like text" + b"\x00\x01",
    ],
)
def test_files_are_refused_whatever_they_are_called(make_source, content):
    def handler(request):
        return httpx.Response(
            200, content=content, headers={"Content-Type": "application/rss+xml"}
        )

    [result] = run(handler, make_source())
    assert result.status == "error"
    assert "refused for safety" in result.error


def test_a_program_is_not_even_downloaded():
    sent = 0

    async def program():
        nonlocal sent
        for _ in range(1000):
            sent += 1
            yield b"MZ\x90\x00" * 1024

    async def main():
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=program()))
        async with HttpFetcher(transport=transport) as http:
            await http.get("https://example.org/feed")

    with pytest.raises(HttpError, match="refused"):
        asyncio.run(main())
    assert sent < 5


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "gb18030"])
def test_every_kind_of_text_is_accepted(encoding):
    text = "<p>安全公告 ção</p>".encode(encoding)

    async def main():
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=text))
        async with HttpFetcher(transport=transport) as http:
            return await http.get("https://example.org/")

    assert asyncio.run(main()).content == text


@pytest.mark.parametrize(
    ("target", "problem"),
    [
        ("https://www.example.org/feed", None),
        ("http://example.org/feed", "unprotected"),
        ("https://127.0.0.1/admin", "private network"),
        ("https://192.168.1.1/", "private network"),
        ("https://router/", "private network"),
    ],
)
def test_where_redirects_may_lead(target, problem):
    visited = []

    def handler(request):
        visited.append(str(request.url))
        if len(visited) == 1:
            return httpx.Response(302, headers={"Location": target})
        return httpx.Response(200, content=b"text")

    async def main():
        async with HttpFetcher(transport=httpx.MockTransport(handler)) as http:
            await http.get("https://example.org/feed")

    if problem is None:
        asyncio.run(main())
        assert visited[-1] == target
    else:
        with pytest.raises(HttpError, match=problem):
            asyncio.run(main())
        assert len(visited) == 1
