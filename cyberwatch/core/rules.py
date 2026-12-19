"""Loading of the editable rule files, with the user's changes merged in."""

from __future__ import annotations

import hashlib
import json
import logging
from functools import cached_property
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger(__name__)

RULE_FILES = ("item_types", "entities", "scoring", "glossary")


class RulesError(ValueError):
    """A rule file cannot be used."""


def merge(base: Any, override: Any) -> Any:
    """Merge ``override`` into ``base``.

    Mappings merge key by key. Anything else is replaced, except that a list
    starting with ``"+"`` extends the original.
    """
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        for key, value in override.items():
            merged[key] = merge(base[key], value) if key in base else merge(None, value)
        return merged
    if isinstance(override, list) and override[:1] == ["+"]:
        return [*(base if isinstance(base, list) else []), *override[1:]]
    return override


def _read(text: str, origin: str) -> dict[str, Any]:
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RulesError(f"{origin}: not valid YAML: {exc}") from exc
    if document is None:
        return {}
    if not isinstance(document, dict):
        raise RulesError(f"{origin}: must be a mapping")
    return document


class Rules:
    """The contents of every rule file."""

    def __init__(self, documents: dict[str, dict[str, Any]]) -> None:
        self.item_types = documents["item_types"]
        self.entities = documents["entities"]
        self.scoring = documents["scoring"]
        self.glossary = documents["glossary"]

    @cached_property
    def analysis_fingerprint(self) -> str:
        """Changes whenever stored items have to be analyzed again."""
        text = json.dumps([self.item_types, self.entities], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()[:16]


def bundled_rules() -> Rules:
    folder = resources.files("cyberwatch.config")
    return Rules(
        {
            name: _read(folder.joinpath(f"{name}.yaml").read_text("utf-8"), name)
            for name in RULE_FILES
        }
    )


def load_rules(user_dir: Path | None = None) -> tuple[Rules, list[str]]:
    """Load the rules and a list of problems found in the user's files.

    A file of the user that is invalid in any way is ignored as a whole, so
    that a typo can never stop items from being processed.
    """
    # Imported here because both modules are compiled from these very rules.
    from cyberwatch.core.analyze import Analyzer
    from cyberwatch.core.dedup import ClusterOptions
    from cyberwatch.core.scoring import Scorer
    from cyberwatch.nlp.translate import Glossary

    default = bundled_rules()
    documents = {name: getattr(default, name) for name in RULE_FILES}
    problems: list[str] = []
    for name in RULE_FILES:
        path = user_dir / f"{name}.yaml" if user_dir else None
        if path is None or not path.is_file():
            continue
        try:
            changed = merge(documents[name], _read(path.read_text("utf-8"), str(path)))
            candidate = Rules({**documents, name: changed})
            Analyzer(candidate)
            Scorer(candidate)
            ClusterOptions(**candidate.scoring["clustering"])
            Glossary(candidate.glossary)
        except Exception as exc:  # Any shape of mistake is possible in free-form YAML.
            problems.append(f"{path.name}: {type(exc).__name__}: {exc}")
            log.warning("Ignored rule file %s: %s", path, exc)
        else:
            documents[name] = changed
    return Rules(documents), problems
