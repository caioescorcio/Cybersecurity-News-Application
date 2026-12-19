"""What the user can configure, other than sources, rules and secrets."""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from cyberwatch.core.db import Database

_PREFIX = "app."


@dataclass(slots=True)
class Settings:
    """Stored in the database, one row each. Defaults apply until changed."""

    #: Minutes between automatic updates. 0 turns them off.
    refresh_minutes: int = 60
    #: Set from the tray menu.
    refresh_paused: bool = False
    close_to_tray: bool = True
    #: Items older than this are deleted, unless starred or with notes. 0 keeps everything.
    retention_days: int = 0
    #: An HTTP proxy. Empty follows the environment.
    proxy: str = ""

    def oldest_kept(self, now: datetime) -> datetime | None:
        return now - timedelta(days=self.retention_days) if self.retention_days else None


def load_settings(db: Database) -> Settings:
    return Settings(
        **{f.name: db.get_setting(_PREFIX + f.name, f.default) for f in fields(Settings)}
    )


def save_settings(db: Database, settings: Settings) -> None:
    for f in fields(Settings):
        db.set_setting(_PREFIX + f.name, getattr(settings, f.name))


def check_proxy(address: str) -> str | None:
    """What is wrong with a proxy address, if anything."""
    if not address:
        return None
    try:
        parts = urlsplit(address)
        valid = parts.scheme in ("http", "https") and parts.hostname and (parts.port or True)
    except ValueError:
        valid = False
    if not valid:
        return "The proxy must look like http://proxy.example.org:8080"
    if "@" in parts.netloc:
        return (
            "The proxy address is not stored encrypted, so it cannot contain a password. "
            "Set the HTTPS_PROXY environment variable instead."
        )
    return None
