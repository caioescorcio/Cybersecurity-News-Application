"""What each site allows robots to read, and how fast."""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser
from weakref import WeakKeyDictionary

from cyberwatch.core.http import USER_AGENT, HttpError, HttpFetcher

log = logging.getLogger(__name__)

#: Seconds between two pages of the same site, unless its robots.txt asks for more.
DEFAULT_DELAY = 1.0
ROBOTS_TIMEOUT = 10.0
ROBOTS_LIFETIME = 3600.0
_NAME = USER_AGENT.split("/")[0]


class RobotsError(Exception):
    """The page must not be read. The message is meant for the user."""


class RobotsRules:
    """Reads the robots.txt of each site once an hour."""

    _shared: WeakKeyDictionary[HttpFetcher, RobotsRules] = WeakKeyDictionary()

    def __init__(self, http: HttpFetcher) -> None:
        self._http = http
        self._sites: dict[str, tuple[asyncio.Task[RobotFileParser | None], float]] = {}

    @classmethod
    def of(cls, http: HttpFetcher) -> RobotsRules:
        """The rules already known by whoever uses the same client."""
        return cls._shared.setdefault(http, cls(http))

    async def require(self, url: str) -> None:
        """Pace the requests to the site of ``url``. Raises if it may not be read."""
        rules = await self._rules(url)
        if rules is None:
            raise RobotsError("the site is not working, so its rules for robots are unknown")
        self._http.slow_down(urlsplit(url).netloc, await self.delay(url))
        if not rules.can_fetch(_NAME, url):
            raise RobotsError("the site does not allow robots to read this page")

    async def delay(self, url: str) -> float:
        """Seconds that the site wants between two requests."""
        rules = await self._rules(url)
        wanted = rules.crawl_delay(_NAME) if rules else None
        return max(DEFAULT_DELAY, float(wanted or 0))

    async def _rules(self, url: str) -> RobotFileParser | None:
        """Rules of a site. ``None`` if they could not be read."""
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        now = asyncio.get_running_loop().time()
        task, expires = self._sites.get(origin, (None, 0.0))
        if task is None or now > expires:
            task = asyncio.create_task(self._load(origin))
            self._sites[origin] = (task, now + ROBOTS_LIFETIME)
        # Shielded: others may be waiting for the same rules.
        return await asyncio.shield(task)

    async def _load(self, origin: str) -> RobotFileParser | None:
        rules = RobotFileParser()
        try:
            response = await self._http.get(f"{origin}/robots.txt", timeout=ROBOTS_TIMEOUT)
        except HttpError as exc:
            # RFC 9309: without a robots.txt (4xx) everything is allowed, but if
            # the server fails, nothing is.
            if exc.status is None or exc.status >= 500 or exc.status == 429:
                log.info("No robots.txt from %s: %s", origin, exc)
                return None
            rules.parse([])
            return rules
        rules.parse(response.content.decode("utf-8", "replace").splitlines())
        return rules
