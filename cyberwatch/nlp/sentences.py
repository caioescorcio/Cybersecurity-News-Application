"""Splits text into sentences and words, without downloaded language data."""

from __future__ import annotations

import re

#: Chinese, Japanese and Korean, which do not put spaces between sentences.
_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
_BREAK = re.compile(
    r"(?<=[。！？；])[”’」』）]?\s*"
    r"|(?<=[.!?…])[\"'”’»)\]]*\s+(?=[\"'“‘«„(\[]?\s?[A-ZÀ-ÖØ-Þ0-9\u3400-\u9fff])"
)
#: A full stop after one of these does not end the sentence.
_ABBREVIATION = re.compile(
    r"(?:\b(?:[A-Za-z]|e\.g|i\.e|etc|vs|cf|no|nr|art|fig|approx|inc|ltd|corp|dr|mr|mrs|ms|prof|st|"
    r"jr|sr|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec|bzw|ca|evtl|ggf|usw|inkl|sog|abs|"
    r"janv|févr|juil|déc|mme|mm|sra?|dra?|av|ex|pág|min|max)|\b(?:[A-Z]\.)+[A-Z])\.$",
    re.I,
)
_WORD = re.compile(r"[^\W_]+(?:[-'’.][^\W_]+)*")


def has_cjk(text: str) -> bool:
    return bool(_CJK.search(text))


def count_cjk(text: str) -> int:
    return len(_CJK.findall(text))


def split_sentences(text: str) -> list[str]:
    """Sentences of ``text``, in order. A line break always ends one."""
    sentences: list[str] = []
    for line in text.splitlines():
        start = 0
        for match in _BREAK.finditer(line):
            # The closing quotes matched belong to the sentence before.
            end = match.start() + len(match[0].rstrip())
            if _ABBREVIATION.search(line, start, end):
                continue
            sentences.append(line[start:end])
            start = match.end()
        sentences.append(line[start:])
    return [s.strip() for s in sentences if s.strip()]


def split_words(text: str) -> list[str]:
    """Lowercase words. Chinese is cut into pairs of characters instead."""
    words: list[str] = []
    for word in _WORD.findall(text.lower()):
        for part in re.findall(rf"{_CJK.pattern}+|[^\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]+", word):
            if has_cjk(part) and len(part) > 1:
                words += (part[i : i + 2] for i in range(len(part) - 1))
            else:
                words.append(part)
    return words
