"""Polite, resilient HTTP client shared by all sources.

It only accepts text. Programs, archives and documents are refused as soon as
their first bytes arrive, whatever the site calls them, so a hijacked feed
cannot bring one in. The only files ever saved are the translation models, by
:meth:`HttpFetcher.download`, and their caller checks their SHA-256.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import ssl
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from types import TracebackType
from typing import Self
from urllib.parse import urlsplit

import httpx
from h2.exceptions import H2Error

from cyberwatch import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"CyberWatch/{__version__} (desktop security news reader)"
RETRIES = 2
MAX_BODY_BYTES = 30_000_000
MAX_RETRY_AFTER_SECONDS = 20.0
CONNECTIONS_PER_HOST = 2
#: How much is received before deciding whether it is text.
SNIFFED_BYTES = 1024
_RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}


#: Formats that could pass for text at a glance.
_FILE_SIGNATURES = (b"%PDF-", b"{\\rtf", b"MZ", b"\x7fELF", b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf")
_UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")


class HttpError(Exception):
    """A request failed for good. The message is meant to be read by the user."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    content: bytes
    headers: httpx.Headers
    url: str
    #: New address, when the server announced a permanent move.
    moved_to: str | None = None


class _Retry(Exception):
    """Internal: the attempt failed in a way worth retrying."""

    def __init__(self, error: HttpError, after: float | None = None) -> None:
        super().__init__(str(error))
        self.error = error
        self.after = after


class HttpFetcher:
    """Async HTTP GET with retries, a body size cap and per-host throttling."""

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        backoff_seconds: float = 1.0,
        min_interval: Mapping[str, float] | None = None,
        proxy: str | None = None,
    ) -> None:
        """``min_interval`` maps a host to the seconds between requests to it.

        Without a ``proxy``, the usual environment variables are followed.
        """
        self._client = httpx.AsyncClient(
            http2=True,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT},
            transport=transport,
            proxy=proxy or None,
            event_hooks={"request": [_check_redirect]},
        )
        self._backoff = backoff_seconds
        self._hosts: defaultdict[str, asyncio.Semaphore] = defaultdict(
            lambda: asyncio.Semaphore(CONNECTIONS_PER_HOST)
        )
        self._min_interval = dict(min_interval or {})
        self._next_slot: dict[str, float] = {}

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._client.aclose()

    async def get(
        self, url: str, *, timeout: float = 15.0, headers: dict[str, str] | None = None
    ) -> Response:
        """GET ``url``. ``timeout`` bounds each attempt as a whole."""
        host = urlsplit(url).netloc
        for attempt in range(RETRIES + 1):
            try:
                async with self._hosts[host]:
                    await self._wait_for_turn(host)
                    return await self._attempt(url, timeout, headers or {})
            except _Retry as retry:
                delay = self._backoff * 3**attempt * random.uniform(0.8, 1.2)
                if retry.after is not None:
                    delay = max(delay, retry.after)
                if attempt == RETRIES or (retry.after or 0) > MAX_RETRY_AFTER_SECONDS:
                    raise retry.error from None
                log.info("Retrying %s in %.1fs: %s", url, delay, retry.error)
                await asyncio.sleep(delay)
        raise AssertionError("unreachable")

    async def download(
        self,
        url: str,
        target: Path,
        *,
        max_bytes: int,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> None:
        """Save a large file to disk, reporting (bytes so far, total)."""
        timeout = httpx.Timeout(30.0)  # Between two chunks, not for the whole file.
        done = 0
        try:
            async with self._client.stream(
                "GET", url, timeout=timeout, extensions={"origin": url}
            ) as response:
                if not response.is_success:
                    raise HttpError(_describe(response.status_code), response.status_code)
                with target.open("wb") as file:
                    async for chunk in response.aiter_bytes():
                        done += len(chunk)
                        if done > max_bytes:
                            raise HttpError("the file is larger than expected")
                        file.write(chunk)
                        if on_progress:
                            on_progress(done, max_bytes)
        except (httpx.HTTPError, httpx.InvalidURL, H2Error) as exc:
            raise HttpError(f"download failed: {exc or type(exc).__name__}") from exc

    def slow_down(self, host: str, seconds: float) -> None:
        """Space requests to ``host`` by at least this many seconds from now on."""
        self._min_interval[host] = max(seconds, self._min_interval.get(host, 0.0))

    async def _wait_for_turn(self, host: str) -> None:
        """Space out requests to hosts that limit their rate."""
        interval = self._min_interval.get(host)
        if not interval:
            return
        now = asyncio.get_running_loop().time()
        slot = max(now, self._next_slot.get(host, 0.0))
        self._next_slot[host] = slot + interval
        await asyncio.sleep(slot - now)

    async def _attempt(
        self, url: str, timeout: float, headers: dict[str, str]
    ) -> Response:
        try:
            async with (
                asyncio.timeout(timeout),
                self._client.stream(
                    "GET", url, headers=headers, timeout=timeout, extensions={"origin": url}
                ) as response,
            ):
                status = response.status_code
                if status in _RETRYABLE_STATUS:
                    raise _Retry(
                        HttpError(_describe(status), status),
                        _retry_after(response.headers),
                    )
                if status != 304 and not response.is_success:
                    raise HttpError(_describe(status), status)
                body = bytearray()
                checked = False
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if not checked and len(body) >= SNIFFED_BYTES:
                        _require_text(body)
                        checked = True
                    if len(body) > MAX_BODY_BYTES:
                        raise HttpError(
                            f"response exceeds {MAX_BODY_BYTES // 1_000_000} MB", status
                        )
                _require_text(body)
                return Response(
                    status=status,
                    content=bytes(body),
                    headers=response.headers,
                    url=str(response.url),
                    moved_to=_permanent_target(response),
                )
        except (TimeoutError, httpx.TimeoutException):
            raise _Retry(HttpError(f"no answer within {timeout:g}s")) from None
        except (httpx.TransportError, H2Error) as exc:  # httpx lets H2Error through.
            error = HttpError(f"connection failed: {exc or type(exc).__name__}")
            if _is_certificate_error(exc):
                raise error from exc  # Will not fix itself within seconds.
            raise _Retry(error) from exc
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise HttpError(f"request failed: {exc}") from exc


def is_public(url: str) -> bool:
    """Whether a link from a third party leads out of the user's own network."""
    host = urlsplit(url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return "." in host and not host.endswith((".local", ".internal", ".localhost"))


async def _check_redirect(request: httpx.Request) -> None:
    """Called before each request, so also before following each redirect."""
    origin, url = request.extensions.get("origin"), str(request.url)
    if origin is None or url == origin:
        return
    if origin.startswith("https:") and not url.startswith("https:"):
        raise HttpError("the site redirects to an unprotected address (http), not followed")
    if is_public(origin) and not is_public(url):
        raise HttpError("the site redirects to a private network, not followed")


def _require_text(body: bytes | bytearray) -> None:
    head = bytes(body[:SNIFFED_BYTES])
    has_binary = b"\0" in head and not head.startswith(_UTF16_MARKS)
    if has_binary or head.lstrip().startswith(_FILE_SIGNATURES):
        raise HttpError("the site sent a file instead of text, refused for safety")


def _is_certificate_error(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _describe(status: int) -> str:
    hint = {
        403: "access denied, the site refuses automated clients",
        404: "not found, the feed has probably moved",
        410: "gone, the feed was removed",
        429: "rate limited",
    }.get(status)
    return f"HTTP {status}" + (f" ({hint})" if hint else "")


def _retry_after(headers: httpx.Headers) -> float | None:
    value = headers.get("Retry-After", "")
    return float(value) if value.isdigit() else None


def _permanent_target(response: httpx.Response) -> str | None:
    """Where a chain of permanent redirects ends, if it starts with one."""
    target = None
    hops = [*response.history, response]
    for hop, following in pairwise(hops):
        if hop.status_code not in (301, 308):
            break
        target = str(following.url)
    return target
