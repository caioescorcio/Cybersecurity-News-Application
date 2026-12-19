"""The search language: words, "exact phrases", AND, OR, NOT, -word and parentheses.

Each term becomes its own full-text lookup and SQL combines them, because FTS5
has no way to say "everything without this word". Nothing is ever a syntax
error: people see results while they are still typing.
"""

from __future__ import annotations

import re

#: Keeps a pasted article from becoming an enormous query.
MAX_TERMS = 40
_TOKENS = re.compile(r'(-?)"([^"]*)"?|([()])|([^\s()"]+)')
_MATCH = "pk IN (SELECT rowid FROM items_fts WHERE items_fts MATCH ?)"

Condition = tuple[str, list[str]]


def search_condition(text: str) -> Condition | None:
    """An SQL condition on ``items`` and its parameters. None if there is nothing to find."""
    return _Parser(text).parse()


class _Parser:
    def __init__(self, text: str) -> None:
        # (kind, value): kind is "term", "AND", "OR", "NOT", "(" or ")".
        self._tokens: list[tuple[str, str]] = []
        for match in _TOKENS.finditer(text):
            minus, phrase, paren, word = match.groups()
            if paren:
                self._tokens.append((paren, ""))
                continue
            if word in ("AND", "OR", "NOT"):
                self._tokens.append((word, ""))
                continue
            if word and word.startswith("-"):
                minus, word = "-", word[1:]
            value = phrase if word is None else word
            if not any(c.isalnum() for c in value):
                continue
            if minus:
                self._tokens.append(("NOT", ""))
            # The word being typed also matches as a prefix.
            unfinished = word is not None and match.end() == len(text)
            self._tokens.append(("term", f'"{value}"' + ("*" if unfinished else "")))
        del self._tokens[MAX_TERMS:]

    def parse(self) -> Condition | None:
        found: Condition | None = None
        while self._tokens:
            if self._tokens[0][0] == ")":  # Never opened.
                self._tokens.pop(0)
                continue
            found = _join("AND", found, self._any())
        return found

    def _next_is(self, *kinds: str) -> bool:
        return bool(self._tokens) and self._tokens[0][0] in kinds

    def _any(self) -> Condition | None:
        found = self._all()
        while self._next_is("OR"):
            self._tokens.pop(0)
            found = _join("OR", found, self._all())
        return found

    def _all(self) -> Condition | None:
        found: Condition | None = None
        while self._tokens and not self._next_is("OR", ")"):
            if self._next_is("AND"):
                self._tokens.pop(0)
                continue
            found = _join("AND", found, self._one())
        return found

    def _one(self) -> Condition | None:
        if not self._tokens or self._next_is("AND", "OR", ")"):
            return None
        kind, value = self._tokens.pop(0)
        if kind == "NOT":
            found = self._one()
            return found and (f"NOT {found[0]}", found[1])
        if kind == "(":
            found = self._any()
            if self._next_is(")"):
                self._tokens.pop(0)
            return found
        return _MATCH, [value]


def _join(operator: str, left: Condition | None, right: Condition | None) -> Condition | None:
    if left is None or right is None:
        return left or right
    return f"({left[0]} {operator} {right[0]})", left[1] + right[1]
