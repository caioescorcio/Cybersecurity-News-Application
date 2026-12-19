"""Detects the language of items whose source mixes several."""

from __future__ import annotations

import re
from functools import cache

from lingua import IsoCode639_1, LanguageDetector, LanguageDetectorBuilder

from cyberwatch.nlp.sentences import count_cjk

_LANGUAGES = ("en", "fr", "de", "pt", "zh", "es", "it", "nl", "ru", "ja", "ko")
#: Product names and jargon look like any language: without this much text,
#: the language that the source declares is more reliable.
MIN_LETTERS = 60
#: Chinese, Japanese and Korean need far fewer characters.
MIN_CJK = 10
MIN_CONFIDENCE = 0.95
MAX_CHARS = 600
_LETTER = re.compile(r"[^\W\d_]")


@cache
def _detector() -> LanguageDetector:
    codes = [getattr(IsoCode639_1, code.upper()) for code in _LANGUAGES]
    return LanguageDetectorBuilder.from_iso_codes_639_1(*codes).build()


def _guess(text: str) -> tuple[str, float]:
    best = _detector().compute_language_confidence_values(text[:MAX_CHARS])[0]
    return best.language.iso_code_639_1.name.lower(), best.value


def detect_language(title: str, summary: str, declared: str) -> str:
    """Language of an item, as an ISO 639-1 code.

    ``declared`` is the language of the source. It is only overruled by clear
    evidence, coming from both the title and the whole text.
    """
    text = f"{title}\n{summary}"
    if len(_LETTER.findall(text)) < MIN_LETTERS and count_cjk(text) < MIN_CJK:
        return declared
    language, confidence = _guess(text)
    if language == declared or confidence < MIN_CONFIDENCE:
        return declared
    return declared if _guess(title)[0] == declared else language
