"""Reads the full text of articles from their web pages, where that is allowed."""

from __future__ import annotations

import asyncio
import logging
import re
import warnings

from cyberwatch.core.http import HttpError, HttpFetcher, is_public
from cyberwatch.core.robots import RobotsError, RobotsRules

log = logging.getLogger(__name__)

PAGE_TIMEOUT = 25.0
MAX_CHARS = 200_000
#: Less text than this is a menu, a consent wall or an error, not an article.
MIN_CHARS = 200
# Printed when trafilatura is imported, about a feature that is not used.
warnings.filterwarnings("ignore", message="SOCKS support in urllib3")
_SIGNATURE = re.compile(r"^-----BEGIN PGP SIGNATURE-----.*", re.S | re.M)
_SIGNED_HEADER = re.compile(r"^-----BEGIN PGP SIGNED MESSAGE-----\n(?:\S.*\n)*", re.M)


class ArticleError(Exception):
    """The article cannot be read. The message is meant for the user."""


class ArticleFetcher:
    """Fetches pages politely: honours robots.txt and its crawl delay."""

    def __init__(self, http: HttpFetcher) -> None:
        self._http = http
        self._robots = RobotsRules.of(http)

    async def fetch(self, url: str) -> str:
        """Plain text of the article at ``url``, one line per paragraph."""
        if not is_public(url):
            raise ArticleError("the address is not on the public internet")
        if url.startswith("http://"):  # Some feeds have old links. Nobody may change the text.
            url = "https://" + url.removeprefix("http://")
        try:
            await self._robots.require(url)
        except RobotsError as exc:
            raise ArticleError(str(exc)) from None
        try:
            response = await self._http.get(
                url, timeout=PAGE_TIMEOUT, headers={"Accept": "text/html, text/plain;q=0.9, */*;q=0.1"}
            )
        except HttpError as exc:
            raise ArticleError(str(exc)) from exc
        kind = response.headers.get("Content-Type", "text/html").partition(";")[0].strip()
        if kind == "text/plain":
            text = plain_article(response.content)
        elif kind in ("text/html", "application/xhtml+xml"):
            text = await asyncio.to_thread(extract_article, response.content, response.url)
        else:
            raise ArticleError(f"the link leads to a file ({kind}), not to an article")
        if len(text) < MIN_CHARS:
            raise ArticleError("no article was found in the page")
        return text

    async def delay(self, url: str) -> float:
        """Seconds that the site wants between two requests."""
        return await self._robots.delay(url)


def plain_article(content: bytes) -> str:
    """An article published as a text file, without its signature if it has one."""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = content.decode("cp1252", "replace")
    text = text.replace("\r\n", "\n")
    signed = _SIGNED_HEADER.sub("", text)
    if signed != text:  # Lines that begin with a dash are escaped.
        text = re.sub(r"^- ", "", _SIGNATURE.sub("", signed), flags=re.M)
    return _clean_lines(text)


def extract_article(page: bytes, url: str) -> str:
    """The main text of a web page, without menus, comments and advertising."""
    import trafilatura  # Slow to import, and not needed by most commands.

    try:
        text = trafilatura.extract(page, url=url, include_comments=False, include_tables=True)
    except Exception as exc:  # Any page can come in, and one must not stop the others.
        log.exception("Extraction failed for %s", url)
        raise ArticleError("the page could not be understood") from exc
    return _clean_lines(text or "")


def _clean_lines(text: str) -> str:
    lines = (" ".join(line.split()) for line in text.splitlines())
    return "\n".join(line for line in lines if line)[:MAX_CHARS]
