"""Exchanges lists of feeds with other readers, as OPML."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable
from urllib.parse import urlsplit
from xml.etree import ElementTree

from cyberwatch.core.models import Category, Country, SourceConfig, SourceType
from cyberwatch.core.source_editor import new_id
from cyberwatch.core.text import collapse

MAX_BYTES = 5_000_000


class OpmlError(ValueError):
    """The file is not a list of feeds."""


def export_opml(sources: Iterable[SourceConfig]) -> str:
    """Every feed, in one folder for each category. Other kinds of source do not fit."""
    root = ElementTree.Element("opml", version="2.0")
    ElementTree.SubElement(ElementTree.SubElement(root, "head"), "title").text = (
        "CyberWatch sources"
    )
    body = ElementTree.SubElement(root, "body")
    folders: defaultdict[Category, list[SourceConfig]] = defaultdict(list)
    for source in sources:
        if source.type in (SourceType.RSS, SourceType.ATOM):
            folders[source.category].append(source)
    for category, members in folders.items():
        folder = ElementTree.SubElement(body, "outline", text=str(category))
        for s in members:
            ElementTree.SubElement(
                folder,
                "outline",
                type="rss",
                text=s.name,
                title=s.name,
                xmlUrl=s.url,
                language=s.language,
                # Readers ignore the attributes that they do not know.
                country=str(s.country),
                trust=str(s.trust_level),
            )
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def parse_opml(content: bytes, existing: Collection[SourceConfig]) -> list[SourceConfig]:
    """The feeds that are not among the ``existing`` sources yet."""
    if len(content) > MAX_BYTES:
        raise OpmlError("The file is too big to be a list of feeds.")
    if b"<!DOCTYPE" in content or b"<!ENTITY" in content:
        raise OpmlError("The file contains definitions that a list of feeds does not need.")
    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError as exc:
        raise OpmlError(f"The file is not valid OPML: {exc}") from None
    if root.tag.lower() != "opml":
        raise OpmlError("The file is not OPML.")
    ids = {s.id for s in existing}
    urls = {s.url for s in existing}
    found: list[SourceConfig] = []

    def visit(outline: ElementTree.Element, folder: str) -> None:
        url = (outline.get("xmlUrl") or "").strip()
        label = collapse(outline.get("title") or outline.get("text") or "")
        if url.startswith(("https://", "http://")) and url not in urls:
            name = label or urlsplit(url).netloc
            source = SourceConfig(
                id=new_id(name, ids),
                name=name,
                url=url,
                type=SourceType.RSS,
                country=_member(Country, outline.get("country"), Country.INTL),
                language=(outline.get("language") or "en")[:2].lower(),
                category=_member(Category, folder, Category.NEWS),
                trust_level=_trust(outline.get("trust")),
            )
            ids.add(source.id)
            urls.add(url)
            found.append(source)
        for child in outline.findall("outline"):
            visit(child, label or folder)

    for body in root.iter("body"):
        for outline in body.findall("outline"):
            visit(outline, "")
    return found


def _member[T](enum: type[T], value: str | None, default: T) -> T:
    try:
        return enum(value)  # type: ignore[call-arg]
    except ValueError:
        return default


def _trust(value: str | None) -> int:
    return int(value) if value in ("1", "2", "3", "4", "5") else 3
