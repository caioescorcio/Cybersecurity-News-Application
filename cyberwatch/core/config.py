"""Loading and validation of ``sources.yaml``.

The bundled file holds the defaults. The user's file, in the config directory,
overrides entries by ``id`` (any subset of fields) and adds new ones. Keeping
the two apart lets an application update ship corrected feed URLs without
discarding the user's changes.
"""

from __future__ import annotations

import logging
import re
from dataclasses import MISSING, fields
from enum import StrEnum
from importlib import resources
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml

from cyberwatch.core.models import (
    Category,
    Country,
    Identity,
    ItemType,
    Purpose,
    SourceConfig,
    SourceType,
)

log = logging.getLogger(__name__)

_FIELDS = {f.name: f for f in fields(SourceConfig)}
_REQUIRED = {
    name
    for name, f in _FIELDS.items()
    if f.default is MISSING and f.default_factory is MISSING
}
_ENUMS: dict[str, type[StrEnum]] = {
    "type": SourceType,
    "country": Country,
    "category": Category,
    "identity": Identity,
    "purpose": Purpose,
    "item_type": ItemType,
}


class ConfigError(ValueError):
    """A source definition is invalid."""


def parse_source(entry: dict[str, Any]) -> SourceConfig:
    """Validate one YAML entry. Raises :class:`ConfigError` with a clear reason."""
    where = f"source {entry.get('id', '?')!r}"
    if unknown := entry.keys() - _FIELDS.keys():
        raise ConfigError(f"{where}: unknown field(s) {', '.join(sorted(unknown))}")
    if missing := _REQUIRED - entry.keys():
        raise ConfigError(f"{where}: missing field(s) {', '.join(sorted(missing))}")

    values = dict(entry)
    for name, enum in _ENUMS.items():
        if name in values:
            try:
                values[name] = enum(values[name])
            except ValueError:
                allowed = ", ".join(enum)
                raise ConfigError(
                    f"{where}: {name} is {values[name]!r}, expected one of: {allowed}"
                ) from None

    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(values["id"])):
        raise ConfigError(f"{where}: id may only contain a-z, 0-9 and '-'")
    if not str(values["url"]).startswith(("https://", "http://")):
        raise ConfigError(f"{where}: url must start with http:// or https://")
    if values["trust_level"] not in range(1, 6):
        raise ConfigError(f"{where}: trust_level must be between 1 and 5")
    for name in ("refresh_minutes", "timeout_seconds", "max_items"):
        value = values.get(name, 1)
        if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
            raise ConfigError(f"{where}: {name} must be a positive number")
    for name in ("enabled", "full_text"):
        if not isinstance(values.get(name, True), bool):
            raise ConfigError(f"{where}: {name} must be true or false")
    if pattern := values.get("include_pattern"):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{where}: invalid include_pattern: {exc}") from None
    if "timezone" in values:
        try:
            ZoneInfo(values["timezone"])
        except (KeyError, ValueError, OSError):
            raise ConfigError(
                f"{where}: unknown timezone {values['timezone']!r}"
            ) from None
    if values["type"] is SourceType.JSON and not values.get("json"):
        raise ConfigError(f"{where}: type json needs a 'json' mapping")
    # One that is off may only be there to explain why it cannot be read.
    if values["type"] is SourceType.HTML and (
        values.get("enabled", True) or values.get("selectors")
    ):
        from cyberwatch.sources.html import check_selectors  # It imports this package.

        try:
            check_selectors(values.get("selectors") or {})
        except ValueError as exc:
            raise ConfigError(f"{where}: {exc}") from None
    return SourceConfig(**values)


def read_entries(text: str, origin: str) -> list[dict[str, Any]]:
    """The raw entries of a sources file. Raises :class:`ConfigError`."""
    try:
        document = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{origin}: not valid YAML: {exc}") from exc
    entries = document.get("sources") if isinstance(document, dict) else None
    if entries is None:
        entries = []
    if not isinstance(entries, list) or not all(
        isinstance(e, dict) and "id" in e for e in entries
    ):
        raise ConfigError(f"{origin}: 'sources' must be a list of entries with an id")
    return entries


def bundled_sources_text() -> str:
    return resources.files("cyberwatch.config").joinpath("sources.yaml").read_text("utf-8")


def read_bundled() -> list[dict[str, Any]]:
    return read_entries(bundled_sources_text(), "bundled sources.yaml")


def load_sources(user_file: Path | None = None) -> tuple[list[SourceConfig], list[str]]:
    """Load bundled sources merged with the user's.

    Returns the valid sources and a list of problems. A mistake in the user's
    file costs them that entry, never the whole application.
    """
    merged: dict[str, dict[str, Any]] = {}
    for entry in read_bundled():
        if entry["id"] in merged:
            raise ConfigError(f"bundled sources.yaml: duplicate id {entry['id']!r}")
        merged[entry["id"]] = entry
    bundled = {key: parse_source(entry) for key, entry in merged.items()}

    problems: list[str] = []
    if user_file and user_file.is_file():
        try:
            overrides = read_entries(user_file.read_text("utf-8"), str(user_file))
        except (ConfigError, OSError, UnicodeDecodeError) as exc:
            overrides = []
            problems.append(str(exc))
        for entry in overrides:
            key = entry["id"]
            try:
                bundled[key] = parse_source({**merged.get(key, {}), **entry})
            except (ConfigError, TypeError) as exc:
                problems.append(str(exc))
    for problem in problems:
        log.warning("Ignored in configuration: %s", problem)
    return list(bundled.values()), problems
