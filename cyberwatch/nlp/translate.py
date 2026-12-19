"""Translation into English, behind a small interface."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from collections.abc import Sequence
from typing import Any, Protocol

from cyberwatch.nlp.identifiers import restore_identifiers
from cyberwatch.nlp.models import MODELS, ModelStore
from cyberwatch.nlp.sentences import has_cjk, split_sentences

log = logging.getLogger(__name__)

#: Languages that are never translated.
READ_AS_IS = frozenset({"en", "pt"})

#: Incremented when a change in the code improves translations, to redo them.
_VERSION = 1
#: Longer sentences are cut at a comma: quality drops sharply with length.
_MAX_SENTENCE = {"zh": 120}
_DEFAULT_MAX_SENTENCE = 400
_MAX_THREADS = 8


class Translator(Protocol):
    """What CyberWatch needs from a translation engine."""

    @property
    def name(self) -> str:
        """Identifies engine and settings. Stored items are redone if it changes."""
        ...

    @property
    def languages(self) -> frozenset[str]:
        """Languages that can be translated into English right now."""
        ...

    def translate(self, texts: Sequence[str], language: str) -> list[str]:
        """Translate each text. Line breaks are kept."""
        ...


class Glossary:
    """Replacements for the jargon that generic models get wrong."""

    def __init__(self, rules: dict[str, dict[str, str]]) -> None:
        self._rules: dict[str, list[tuple[re.Pattern[str], str]]] = {}
        for language, entries in rules.items():
            compiled = []
            for pattern, replacement in entries.items():
                pattern, replacement = str(pattern), str(replacement)
                if language == "zh":
                    replacement = f" {replacement} "  # Chinese has no spaces around.
                else:
                    pattern = rf"(?<!\w)(?:{pattern})(?!\w)"
                try:
                    regex = re.compile(pattern, re.I)
                    regex.sub(replacement, "")  # Checks the replacement as well.
                except (re.error, IndexError) as exc:
                    raise ValueError(f"glossary: {language}: {pattern}: {exc}") from exc
                compiled.append((len(pattern), regex, replacement))
            # Longest first: "remote code execution" before "code".
            compiled.sort(key=lambda rule: -rule[0])
            self._rules[language] = [(regex, text) for _, regex, text in compiled]

    def apply(self, text: str, language: str) -> str:
        for regex, replacement in self._rules.get(language, ()):
            text = regex.sub(replacement, text)
        return text


class ArgosTranslator:
    """Offline translation with the Argos models. Safe to use from any thread."""

    def __init__(self, store: ModelStore, glossary: dict[str, dict[str, str]]) -> None:
        self._store = store
        self._glossary = Glossary(glossary)
        rules = json.dumps(glossary, sort_keys=True).encode()
        self._name = f"argos-{_VERSION}-{hashlib.sha256(rules).hexdigest()[:12]}"
        self._loaded: dict[str, tuple[Any, Any]] = {}
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        return self._name

    @property
    def languages(self) -> frozenset[str]:
        return frozenset(code for code in MODELS if self._store.path(code))

    def translate(self, texts: Sequence[str], language: str) -> list[str]:
        pieces: list[str] = []
        layout: list[list[list[int]]] = []  # Text -> line -> indexes in "pieces".
        for text in texts:
            lines = []
            for line in text.splitlines() or [""]:
                parts = _pieces(line, language)
                lines.append(list(range(len(pieces), len(pieces) + len(parts))))
                pieces += parts
            layout.append(lines)
        done = self._translate_pieces(pieces, language)
        return [
            "\n".join(" ".join(done[i] for i in line if done[i]) for line in lines)
            for lines in layout
        ]

    def _translate_pieces(self, pieces: list[str], language: str) -> list[str]:
        foreign = [p for p in pieces if _needs_translation(p, language)]
        if not foreign:
            return pieces
        # Repeated sentences, common in advisories, are translated once.
        unique = list(dict.fromkeys(foreign))
        with self._lock:
            engine, tokenizer = self._load(language)
            results = engine.translate_batch(
                [
                    tokenizer.encode(self._glossary.apply(p, language), out_type=str)
                    for p in unique
                ],
                beam_size=2,
                batch_type="tokens",
                max_batch_size=1024,
                max_decoding_length=400,
                replace_unknowns=True,
            )
        translated = {
            piece: self._finish(piece, "".join(result.hypotheses[0]), language)
            for piece, result in zip(unique, results, strict=True)
        }
        return [translated.get(p, p) for p in pieces]

    def _finish(self, source: str, raw: str, language: str) -> str:
        text = " ".join(raw.replace("\u2581", " ").split())
        text = self._glossary.apply(text, "english")
        return restore_identifiers(source, text, latin_is_foreign=language == "zh")

    def _load(self, language: str) -> tuple[Any, Any]:
        if language not in self._loaded:
            # Imported on first use: they take a while, and may never be needed.
            import ctranslate2
            import sentencepiece

            path = self._store.path(language)
            if path is None:
                raise LookupError(f"no translation model installed for {language!r}")
            threads = max(1, min(_MAX_THREADS, (os.cpu_count() or 2) // 2))
            self._loaded[language] = (
                ctranslate2.Translator(
                    str(path / "model"), device="cpu", compute_type="int8", intra_threads=threads
                ),
                sentencepiece.SentencePieceProcessor(
                    model_file=str(path / "sentencepiece.model")
                ),
            )
        return self._loaded[language]


def _needs_translation(text: str, language: str) -> bool:
    """Skips code, names and English inside Chinese articles."""
    return has_cjk(text) if language == "zh" else any(c.isalpha() for c in text)


def _pieces(line: str, language: str) -> list[str]:
    """Sentences of a line, the longest ones cut further at commas."""
    limit = _MAX_SENTENCE.get(language, _DEFAULT_MAX_SENTENCE)
    result: list[str] = []
    for sentence in split_sentences(line):
        while len(sentence) > limit:
            cut = max(sentence.rfind(mark, limit // 3, limit) for mark in ("，", "、", ", ", "："))
            cut = cut if cut > 0 else sentence.rfind(" ", limit // 3, limit)
            cut = cut if cut > 0 else limit - 1
            result.append(sentence[: cut + 1].strip())
            sentence = sentence[cut + 1 :].strip()
        if sentence:
            result.append(sentence)
    return result
