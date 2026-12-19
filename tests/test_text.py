from datetime import UTC, datetime

import feedparser
import pytest

from cyberwatch.core.text import (
    canonical_url,
    clean_title,
    html_to_paragraphs,
    html_to_text,
    item_id,
    shorten,
    strip_feed_footer,
    to_utc,
)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("HTTPS://Example.ORG:443/a?utm_source=rss&id=7#top", "https://example.org/a?id=7"),
        ("https://example.org", "https://example.org/"),
        ("/vuldb/1", "https://base.example/vuldb/1"),
        ("https://example.org/#/vuln/9", "https://example.org/#/vuln/9"),
        ("https://example.org:8443/x?a=b%20c", "https://example.org:8443/x?a=b%20c"),
        ("javascript:alert(1)", None),
        ("file:///C:/Windows/system32/calc.exe", None),
        ("https://example.org:notaport/", None),
    ],
)
def test_canonical_url(url, expected):
    assert canonical_url(url, "https://base.example/feed") == expected


def test_item_id_ignores_scheme_and_trailing_slash():
    assert item_id("http://example.org/a/") == item_id("https://example.org/a")
    assert item_id("https://example.org/a") != item_id("https://example.org/b")
    assert item_id("https://example.org/a", "x") != item_id("https://example.org/a", "y")


def test_titles_keep_tags_that_are_their_subject():
    assert clean_title("XSS via &lt;script&gt; in <b>Foo</b> &amp;amp; Bar") == (
        "XSS via <script> in Foo & Bar"
    )


def test_html_to_text():
    markup = "<p>One&nbsp;<b>two</b></p><script>evil()</script><p>three</p>"
    assert html_to_text(markup) == "One two three"
    assert html_to_text("R&amp;D  team") == "R&D team"
    assert html_to_text("") == ""


def test_shorten():
    assert shorten("short", 10) == "short"
    assert shorten("one two three four", 15) == "one two three…"
    chinese = "漏洞" * 20
    assert shorten(chinese, 10) == chinese[:9] + "…"


@pytest.mark.parametrize(
    ("raw", "zone", "expected"),
    [
        ("Thu, 17 Dec 2026 11:31:50 CET", "UTC", datetime(2026, 12, 17, 10, 31, 50)),
        ("2026-12-16 18:30:05", "Asia/Shanghai", datetime(2026, 12, 16, 10, 30, 5)),
        ("2026-12-16 18:30:05", "UTC", datetime(2026, 12, 16, 18, 30, 5)),
        ("2026-12-16T18:30:05+08:00", "UTC", datetime(2026, 12, 16, 10, 30, 5)),
        ("Wed, 16 Dec 2026 18:30:05 GMT", "Asia/Shanghai", datetime(2026, 12, 16, 18, 30, 5)),
        ("Wed, 16 Dec 2026 18:30:05 EST", "Asia/Shanghai", datetime(2026, 12, 16, 23, 30, 5)),
        ("2026-12-16T18:30:05.123Z", "Asia/Shanghai", datetime(2026, 12, 16, 18, 30, 5)),
        ("2026-12-16", "UTC", datetime(2026, 12, 16)),
    ],
)
def test_to_utc_with_feedparser(raw, zone, expected):
    feed = feedparser.parse(
        f"<rss version='2.0'><channel><item><pubDate>{raw}</pubDate></item></channel></rss>"
    )
    entry = feed.entries[0]
    moment = to_utc(entry.published, entry.published_parsed, zone)
    assert moment == expected.replace(tzinfo=UTC)


def test_to_utc_without_feedparser():
    assert to_utc("2026-12-17T15:21:08.500") == datetime(2026, 12, 17, 15, 21, 8, 500_000, UTC)
    assert to_utc("Wed, 16 Dec 2026 18:30:05 +0100") == datetime(2026, 12, 16, 17, 30, 5, 0, UTC)
    assert to_utc("yesterday") is None
    assert to_utc("") is None
    assert to_utc(None) is None


def test_html_escaped_twice():
    # Seen in LeMagIT and Computer Weekly.
    assert html_to_text("&lt;p&gt;Des&amp;nbsp;experts &lt;b&gt;alertent&lt;/b&gt;&lt;/p&gt;") == (
        "Des experts alertent"
    )
    assert html_to_text("XSS via &lt;script&gt; tags") == "XSS via <script> tags"


def test_paragraphs_are_kept():
    markup = "<h2>Title</h2><p>One <b>two</b>\nthree</p><ul><li>a</li><li>b</li></ul>x<br>y"
    assert html_to_paragraphs(markup) == "Title\nOne two three\na\nb\nx\ny"
    assert html_to_paragraphs("plain text") == "plain text"


def test_wordpress_footer():
    footers = (
        "The post Big news appeared first on Example.",
        "Cet article Titre est apparu en premier sur ZATAZ.COM .",
        "O post Título apareceu primeiro em Boletim.",
    )
    for footer in footers:
        assert strip_feed_footer(f"A summary. {footer}") == "A summary."
    assert strip_feed_footer("The post office was hacked.") == "The post office was hacked."
