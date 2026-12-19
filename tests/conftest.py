"""Shared fixtures. No test touches the network or the user's real folders."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from cyberwatch.core.config import load_sources, parse_source
from cyberwatch.core.models import RawItem, SourceConfig
from cyberwatch.sources import create_source

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep configuration, data and logs of every test in a temporary folder."""
    monkeypatch.setenv("CYBERWATCH_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


class _MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        self.passwords: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.passwords.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.passwords[service, username] = password

    def delete_password(self, service: str, username: str) -> None:
        if self.passwords.pop((service, username), None) is None:
            raise PasswordDeleteError


@pytest.fixture(autouse=True)
def no_real_keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Never read or change the user's own keys."""
    for name in ("NVD_API_KEY", "GITHUB_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    previous = keyring.get_keyring()
    keyring.set_keyring(_MemoryKeyring())
    yield
    keyring.set_keyring(previous)


@pytest.fixture(scope="session")
def bundled() -> dict[str, SourceConfig]:
    return {s.id: s for s in load_sources()[0]}


@pytest.fixture
def make_source() -> Callable[..., SourceConfig]:
    def make(**overrides: object) -> SourceConfig:
        entry = {
            "id": "test",
            "name": "Test",
            "url": "https://example.org/feed",
            "type": "rss",
            "country": "INTL",
            "language": "en",
            "category": "news",
            "trust_level": 3,
        }
        return parse_source(entry | overrides)

    return make


@pytest.fixture
def parse_fixture(bundled: dict[str, SourceConfig]) -> Callable[[str, str], list[RawItem]]:
    """Parse a saved document with the real configuration of a bundled source."""

    def parse(source_id: str, filename: str) -> list[RawItem]:
        config = bundled[source_id]
        return create_source(config).parse((FIXTURES / filename).read_bytes(), config.url)

    return parse
