"""Changes the user's ``sources.yaml`` on behalf of the interface.

Only what differs from the bundled definition is written, so that updates of
CyberWatch keep correcting the rest.
"""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Collection, Iterable
from dataclasses import MISSING, fields
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from cyberwatch.core.config import ConfigError, parse_source, read_bundled, read_entries
from cyberwatch.core.models import SourceConfig

_HEADER = """\
# Your sources, and your changes to the bundled ones. CyberWatch rewrites this
# file when you use its "Sources" window; the previous version is kept next to it.
"""


class SourceEditor:
    """Every change is written at once. Raises :class:`ConfigError` or ``OSError``."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._bundled = {entry["id"]: entry for entry in read_bundled()}

    def is_bundled(self, source_id: str) -> bool:
        return source_id in self._bundled

    def is_changed(self, source_id: str) -> bool:
        return self.is_bundled(source_id) and any(e["id"] == source_id for e in self._read())

    def save(self, *sources: SourceConfig) -> None:
        """Add sources, or replace those with the same id."""
        entries = {entry["id"]: entry for entry in self._read()}
        for source in sources:
            entry = to_entry(source)
            parse_source(entry)  # Never write what could not be read back.
            if bundled := self._bundled.get(source.id):
                defaults = to_entry(parse_source(bundled), every_field=True)
                complete = to_entry(source, every_field=True)
                entry = {k: v for k, v in complete.items() if v != defaults[k]}
                if not entry:
                    entries.pop(source.id, None)
                    continue
            entries[source.id] = {"id": source.id, **entry}
        self._write(entries.values())

    def remove(self, source_id: str) -> None:
        """Forget a source of the user, or their changes to a bundled one."""
        self._write(e for e in self._read() if e["id"] != source_id)

    def _read(self) -> list[dict[str, Any]]:
        if not self._path.is_file():
            return []
        return read_entries(self._path.read_text("utf-8"), str(self._path))

    def _write(self, entries: Iterable[dict[str, Any]]) -> None:
        text = _HEADER + yaml.safe_dump(
            {"sources": list(entries)}, allow_unicode=True, sort_keys=False, width=1000
        )
        if self._path.is_file():
            backup = self._path.with_suffix(".yaml.bak")
            backup.write_bytes(self._path.read_bytes())
        # Replaced in one step: a crash must not leave half a file.
        temporary = self._path.with_suffix(".yaml.tmp")
        temporary.write_text(text, "utf-8")
        os.replace(temporary, self._path)


def to_entry(source: SourceConfig, *, every_field: bool = False) -> dict[str, Any]:
    """A source as written in YAML, without the fields left at their default."""
    entry: dict[str, Any] = {}
    for f in fields(SourceConfig):
        value = getattr(source, f.name)
        default = f.default if f.default_factory is MISSING else f.default_factory()
        if every_field or value != default:
            entry[f.name] = str(value) if isinstance(value, StrEnum) else value
    return entry


def new_id(name: str, taken: Collection[str]) -> str:
    """An unused id that resembles the name of the source."""
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    base = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:40].rstrip("-") or "source"
    candidate, number = base, 2
    while candidate in taken:
        candidate, number = f"{base}-{number}", number + 1
    return candidate


__all__ = ["ConfigError", "SourceEditor", "new_id", "to_entry"]
