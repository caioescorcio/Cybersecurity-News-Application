"""Short summaries of articles, behind a small interface."""

from __future__ import annotations

import re
from functools import cache
from typing import Any, Protocol

from cyberwatch.nlp.sentences import has_cjk, split_sentences, split_words

MIN_SENTENCES, MAX_SENTENCES = 3, 5
#: The essential comes first in news. This also bounds the computation.
MAX_CONSIDERED = 150

_SUMY_LANGUAGES = {
    "en": "english", "fr": "french", "de": "german", "pt": "portuguese", "zh": "chinese",
    "es": "spanish", "it": "italian",
}  # fmt: skip
#: Table rows, list items and headings of sections, as written by the extractor.
_NOT_PROSE = re.compile(r"^\s*(?:[|#*•·-]|\d+[.)]\s|https?://)")
_ENDS = re.compile(r"[.!?。！？…][\"'”’»)\]』」]*$")
_BOILERPLATE = re.compile(
    r"\b(?:cookies?|newsletter|subscribe|sign up|read more|click here|all rights reserved|"
    r"follow us|abonnez-vous|lire aussi|s.inscrire|jetzt lesen|mehr zum thema|inscreva-se|"
    r"leia também|leia mais)\b|严禁用于|原文链接|仅供.{0,12}学习|转载",
    re.I,
)


class Summarizer(Protocol):
    """What CyberWatch needs to summarize articles."""

    def summarize(self, text: str, language: str) -> str:
        """Summarize a text in 3 to 5 sentences, in its own language."""
        ...


class _Tokenizer:
    """Gives ``sumy`` our own word splitter, as its own needs a download."""

    @staticmethod
    def to_words(sentence: str) -> list[str]:
        return split_words(sentence)


class LexRankSummarizer:
    """Picks the most representative sentences. A formula: offline, and never invents."""

    def summarize(self, text: str, language: str) -> str:
        sentences = prose(text)[:MAX_CONSIDERED]
        separator = "" if language == "zh" else " "
        if len(sentences) <= MIN_SENTENCES:
            return separator.join(sentences)
        wanted = min(MAX_SENTENCES, max(MIN_SENTENCES, len(sentences) // 8 + 2))
        return separator.join(self._pick(sentences, language, wanted))

    @staticmethod
    def _pick(sentences: list[str], language: str, wanted: int) -> list[str]:
        from sumy.models.dom import ObjectDocumentModel, Paragraph, Sentence

        document = ObjectDocumentModel(
            [Paragraph([Sentence(s, _Tokenizer) for s in sentences])]
        )
        ranked = [str(s) for s in _lexrank(language)(document, wanted)]
        # The opening sentence of a news item says what happened.
        chosen = {sentences[0], *[s for s in ranked if s != sentences[0]][: wanted - 1]}
        return [s for s in sentences if s in chosen]


@cache
def _lexrank(language: str) -> Any:
    from sumy.nlp.stemmers import Stemmer, null_stemmer
    from sumy.summarizers.lex_rank import LexRankSummarizer as LexRank
    from sumy.utils import get_stop_words

    name = _SUMY_LANGUAGES.get(language)
    if name is None:
        return LexRank()
    engine = LexRank(null_stemmer if language == "zh" else Stemmer(name))
    engine.stop_words = get_stop_words(name)
    return engine


def prose(text: str) -> list[str]:
    """The sentences worth quoting: no headings, tables, code or boilerplate."""
    lines = text.splitlines()
    found: list[str] = []
    for line in lines:
        if _NOT_PROSE.match(line):
            continue
        for sentence in split_sentences(line):
            shortest, longest = (12, 200) if has_cjk(sentence) else (40, 450)
            letters = sum(c.isalpha() or c.isspace() for c in sentence)
            if (
                shortest <= len(sentence) <= longest
                and letters >= 0.75 * len(sentence)
                and _ENDS.search(sentence)
                and not _BOILERPLATE.search(sentence)
            ):
                found.append(sentence)
    return list(dict.fromkeys(found))
