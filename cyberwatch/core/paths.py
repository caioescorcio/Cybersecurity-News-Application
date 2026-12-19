"""Per-user locations, resolved for the current OS by ``platformdirs``."""

from __future__ import annotations

import os
from pathlib import Path

from platformdirs import PlatformDirs

_dirs = PlatformDirs("CyberWatch", appauthor=False)


def _resolve(kind: str, default: Path) -> Path:
    """Return a directory, honouring ``CYBERWATCH_HOME`` (tests, portable use)."""
    home = os.environ.get("CYBERWATCH_HOME")
    path = Path(home) / kind if home else default
    path.mkdir(parents=True, exist_ok=True)
    return path


def config_dir() -> Path:
    return _resolve("config", _dirs.user_config_path)


def data_dir() -> Path:
    return _resolve("data", _dirs.user_data_path)


def log_dir() -> Path:
    return _resolve("logs", _dirs.user_log_path)


def database_path() -> Path:
    return data_dir() / "cyberwatch.db"


def models_dir() -> Path:
    """Translation models. May not exist."""
    return data_dir() / "models"


def user_sources_path() -> Path:
    """The user's own sources and overrides. May not exist."""
    return config_dir() / "sources.yaml"
