"""Keeps identifiers intact through machine translation.

Translation models rewrite what they do not know: ``CVE-2026-120201`` has come
out as ``CVE-2026-1201``, which is another vulnerability. After translating,
the identifiers of the original are looked for, and restored where needed.
"""

from __future__ import annotations

import re

from rapidfuzz import fuzz

_CVE = re.compile(r"CVE-\d{4}-\d+", re.I)
#: Anything that the model made out of a CVE id.
_CVE_LIKE = re.compile(r"\bCVE[\s-]{0,3}\d{2,6}(?:-\s?\d+)?(?!\w)", re.I)
_TOKEN = re.compile(
    r"https?://[^\s\u3000-\u9fff\uff00-\uffef]*[A-Za-z0-9/]"
    r"|[A-Za-z0-9](?:[A-Za-z0-9_.+/:#@-]*[A-Za-z0-9])?"
)
MIN_LENGTH = 4
#: From 0 to 100. Below this, two tokens are considered unrelated.
MIN_LIKENESS = 75
_PLURAL = re.compile(r"(?:e?s|'s)$", re.I)


def _is_identifier(token: str, *, latin_is_foreign: bool) -> bool:
    if len(token) < MIN_LENGTH:
        return False
    if token.isdigit():
        return len(token) == 4 and token[:2] in ("19", "20")  # A year.
    if latin_is_foreign or "://" in token:
        return True
    has_digit = any(c.isdigit() for c in token)
    has_inner_capital = any(c.isupper() for c in token[1:]) and not token.isupper()
    return (has_digit and any(c.isalpha() for c in token)) or (
        has_inner_capital or token.count(".") >= 2
    )


def _same_word(a: str, b: str) -> bool:
    return _PLURAL.sub("", a.lower()) == _PLURAL.sub("", b.lower())


def restore_identifiers(source: str, translated: str, *, latin_is_foreign: bool) -> str:
    """Put back the identifiers of ``source`` that ``translated`` has altered.

    ``latin_is_foreign`` is for Chinese, where any word in Latin letters is a
    name that has to be copied as it is.
    """
    translated = _restore_cves(source, translated)
    original = set(_TOKEN.findall(source))
    present = set(_TOKEN.findall(translated))
    altered = {t for t in present - original if len(t) >= MIN_LENGTH and not _CVE.fullmatch(t)}
    for token in sorted(original - present, key=len, reverse=True):
        if not _is_identifier(token, latin_is_foreign=latin_is_foreign) or _CVE.fullmatch(token):
            continue
        if any(_same_word(token, other) for other in altered):
            continue
        best = max(altered, key=lambda other: fuzz.ratio(token, other), default=None)
        if best is None or fuzz.ratio(token, best) < MIN_LIKENESS:
            continue
        altered.discard(best)
        translated = re.sub(
            rf"(?<![A-Za-z0-9]){re.escape(best)}(?![A-Za-z0-9])", lambda _: token, translated
        )
    return translated


def _restore_cves(source: str, translated: str) -> str:
    wanted = list(dict.fromkeys(c.upper() for c in _CVE.findall(source)))
    kept = {c.upper() for c in _CVE.findall(translated)} & set(wanted)
    missing = [c for c in wanted if c not in kept]

    def fix(match: re.Match[str]) -> str:
        if match[0].upper() in wanted:
            return match[0]
        candidates = missing or wanted
        closest = max(candidates, key=lambda c: fuzz.ratio(c, match[0].upper()), default="")
        if missing:
            missing.remove(closest)
        elif fuzz.ratio(closest, match[0].upper()) < MIN_LIKENESS:
            return ""  # Not in the original: the model made it up.
        return closest

    if wanted or _CVE.search(translated):
        translated = _CVE_LIKE.sub(fix, translated)
    if missing:
        translated = f"{translated.rstrip()} ({', '.join(missing)})"
    return translated
