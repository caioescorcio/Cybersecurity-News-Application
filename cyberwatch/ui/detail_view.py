"""Shows one item: its text, its CVEs and everything related."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from html import escape
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from PySide6.QtCore import QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QButtonGroup,
    QHBoxLayout,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from cyberwatch.core.cve_store import CveStore
from cyberwatch.core.cvss import explain_vector
from cyberwatch.core.db import Database
from cyberwatch.core.models import LANGUAGE_NAMES, ItemType, Level
from cyberwatch.core.query import related_items, set_notes, set_starred
from cyberwatch.ui.item_list import relative_time
from cyberwatch.ui.theme import LEVEL_COLORS, Theme

#: An advisory can list hundreds of CVEs.
MAX_CVES = 12
MAX_LINKS = 12
NOTES_DELAY_MS = 700
#: Opening a link to one of these asks first.
RISKY_FILES = frozenset(
    """.exe .msi .msix .appx .scr .com .bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta .lnk .url .reg
    .dll .sys .cpl .jar .apk .ipa .dmg .pkg .deb .rpm .appimage .sh .run .py .bin .elf .iso .img
    .vhd .vhdx .zip .rar .7z .gz .tgz .tar .xz .bz2 .cab .docm .xlsm .pptm .dotm .xlam .one
    .chm""".split()
)
_ORIGINS = {"metasploit": "Metasploit", "exploitdb": "Exploit-DB", "github": "GitHub, unverified"}


class Mode(StrEnum):
    SUMMARY = "Summary"
    FULL = "Full article"
    ORIGINAL = "Original"


@dataclass(slots=True)
class CveDetails:
    id: str
    row: sqlite3.Row | None
    exploits: list[sqlite3.Row]


@dataclass(slots=True)
class ItemDetails:
    """Everything shown about an item, read from the database at once."""

    row: sqlite3.Row
    cves: list[CveDetails]
    other_cves: int
    related: list[sqlite3.Row]
    problems: list[str] = field(default_factory=list)


def load_details(db: Database, item_id: str, problems: Sequence[str] = ()) -> ItemDetails:
    store = CveStore(db)
    rows = db.connection.execute(
        """
        SELECT cve_id FROM item_cves LEFT JOIN cves ON cves.id = cve_id WHERE item_id = ?
        ORDER BY is_primary DESC, COALESCE(MAX(cvss3_score, cvss4_score), cvss3_score,
                                           cvss4_score) DESC, cve_id
        """,
        (item_id,),
    )
    ids = [row["cve_id"] for row in rows]
    return ItemDetails(
        row=db.get_item(item_id),
        cves=[CveDetails(c, store.get(c), store.exploits(c)) for c in ids[:MAX_CVES]],
        other_cves=max(0, len(ids) - MAX_CVES),
        related=related_items(db, item_id),
        problems=list(problems),
    )


def render(
    details: ItemDetails,
    mode: Mode,
    theme: Theme,
    source_names: Mapping[str, str],
    *,
    waiting: bool = False,
) -> str:
    """The item as rich text. Everything that comes from outside is escaped."""
    row = details.row
    original = mode is Mode.ORIGINAL
    title = row["title"] if original else row["title_en"] or row["title"]
    background, color = LEVEL_COLORS[Level(row["level"])]
    when = datetime.fromtimestamp(row["sort_date"], UTC)
    meta = [
        source_names.get(row["source_id"], row["source_id"]),
        f"{when.astimezone():%d %b %Y, %H:%M} ({relative_time(when)})",
        ItemType(row["item_type"]).label,
    ]
    if row["author"] and row["author"] != meta[0]:
        meta.append(row["author"])
    parts = [
        f"<h2>{escape(title)}</h2>",
        f"<p><span style='background-color:{background};color:{color}'>"
        f"&nbsp;<b>{row['level'].upper()} {row['score']:.0f}</b>&nbsp;</span>"
        f"&nbsp; <span class='muted'>{escape('  ·  '.join(meta))}</span></p>",
    ]
    if row["title_en"] and not original:
        language = LANGUAGE_NAMES.get(row["language"], row["language"])
        parts.append(
            f"<p class='muted'>Translated from {language}: <i>{escape(row['title'])}</i></p>"
        )
    parts.append(_paragraphs(_text(row, mode, waiting)))
    parts += [f"<p class='muted'>Note: {escape(p)}</p>" for p in details.problems]
    parts += [_cve(c) for c in details.cves]
    if details.other_cves:
        parts.append(f"<p class='muted'>And {details.other_cves} more CVEs.</p>")
    parts.append(_why(row))
    if details.related:
        parts.append("<h3>Related items</h3><ul>")
        parts += [_related(r, source_names) for r in details.related]
        parts.append("</ul>")
    style = (
        "h2 { font-size: 17pt; } h3 { font-size: 12pt; margin-top: 18px; }"
        f".muted {{ color: {theme.muted}; }} a {{ color: {theme.accent}; text-decoration: none; }}"
        f".alert {{ color: {theme.danger}; font-weight: 600; }} td {{ padding: 1px 14px 1px 0; }}"
    )
    return f"<html><head><style>{style}</style></head><body>{''.join(parts)}</body></html>"


def _text(row: sqlite3.Row, mode: Mode, waiting: bool) -> str:
    missing = "This source only gives a title."
    if mode is Mode.ORIGINAL:
        text = row["full_text"] or row["raw_summary"]
    elif mode is Mode.SUMMARY:
        text = row["digest"] or row["summary_en"] or row["raw_summary"]
    else:
        missing = "The full article could not be read. Open it in the browser instead."
        text = row["full_text_en"]
        if not text and not (row["translated_with"] and waiting):
            text = row["full_text"] or row["summary_en"] or row["raw_summary"]
    return text or ("One moment…" if waiting else missing)


def _paragraphs(text: str) -> str:
    return "".join(
        f"<p style='line-height:140%'>{escape(line)}</p>" for line in text.splitlines() if line
    )


def _link(url: str, text: str) -> str:
    return f"<a href='{escape(url, quote=True)}'>{escape(text)}</a>"


def _cve(cve: CveDetails) -> str:
    row = cve.row
    html = [f"<h3>{_link(f'https://nvd.nist.gov/vuln/detail/{cve.id}', cve.id)}</h3>"]
    if row is None or not row["description"]:
        html.append("<p class='muted'>NVD has not described this CVE yet.</p>")
    else:
        html.append(f"<p>{escape(row['description'])}</p>")
    if row is not None:
        html.append("<table>")
        html += [
            f"<tr><td class='muted'>{name}</td><td>{value}</td></tr>"
            for name, value in _cve_facts(row)
        ]
        html.append("</table>")
    if cve.exploits:
        html.append("<p><b>Public exploit information</b></p><ul>")
        for exploit in cve.exploits[:MAX_LINKS]:
            origin = exploit["origin"].split(":")[0]
            html.append(
                f"<li>{_link(exploit['url'], exploit['title'] or exploit['url'])} "
                f"<span class='muted'>{escape(_ORIGINS.get(origin, origin))}</span></li>"
            )
        html.append("</ul>")
    references = json.loads(row["refs"])[:MAX_LINKS] if row is not None else []
    if references:
        html.append("<p><b>References</b></p><ul>")
        for reference in references:
            url = reference["url"]
            tags = ", ".join(reference.get("tags") or ["Reference"])
            html.append(
                f"<li>{_link(url, urlsplit(url).netloc or url)} "
                f"<span class='muted'>{escape(tags)}</span></li>"
            )
        html.append("</ul>")
    return "".join(html)


def _cve_facts(row: sqlite3.Row) -> list[tuple[str, str]]:
    """(name, rich text) pairs."""
    facts: list[tuple[str, str]] = []
    if row["kev_added"] is not None:
        added = datetime.fromtimestamp(row["kev_added"], UTC)
        ransomware = ", used by ransomware" if row["kev_ransomware"] else ""
        facts.append(
            ("CISA KEV", f"<span class='alert'>Exploited. Added {added:%d %b %Y}{ransomware}</span>")
        )
    elif row["ssvc_exploitation"] == "active":
        facts.append(("CISA SSVC", "<span class='alert'>Exploitation is active</span>"))
    for version in ("3", "4"):
        score = row[f"cvss{version}_score"]
        if score is not None:
            explained = ", ".join(
                f"{escape(name)}: <b>{escape(value)}</b>"
                for name, value in explain_vector(row[f"cvss{version}_vector"] or "")
            )
            facts.append((f"CVSS v{version}", f"<b>{score}</b>&nbsp; {explained}"))
    if row["epss"] is not None:
        facts.append(
            (
                "EPSS",
                f"<b>{row['epss']:.1%}</b> chance of exploitation in the next 30 days, "
                f"higher than {row['epss_percentile']:.0%} of all CVEs",
            )
        )
    if cwes := json.loads(row["cwes"]):
        facts.append(("Weakness", ", ".join(_cwe(c) for c in cwes)))
    if products := json.loads(row["products"]):
        names = [f"{vendor} {product}".replace("_", " ") for vendor, product in products]
        more = f" and {len(names) - 10} more" if len(names) > 10 else ""
        facts.append(("Affects", escape(", ".join(names[:10])) + more))
    return facts


def _cwe(cwe: str) -> str:
    number = cwe.removeprefix("CWE-")
    if not number.isdigit():
        return escape(cwe)
    return _link(f"https://cwe.mitre.org/data/definitions/{number}.html", cwe)


def _why(row: sqlite3.Row) -> str:
    rows = "".join(
        f"<tr><td align='right'><b>{f['points']:+.1f}</b></td><td>{escape(f['name'])}</td>"
        f"<td class='muted'>{escape(f['detail'])}</td></tr>"
        for f in json.loads(row["score_details"] or "[]")
    )
    return f"<h3>Why this score</h3><table>{rows}</table>"


def _related(row: sqlite3.Row, source_names: Mapping[str, str]) -> str:
    when = relative_time(datetime.fromtimestamp(row["sort_date"], UTC))
    source = source_names.get(row["source_id"], row["source_id"])
    link = _link(f"item:{row['id']}", row["title_en"] or row["title"])
    return f"<li>{link} <span class='muted'>{escape(source)}, {when}</span></li>"


class DetailView(QWidget):
    """The right-hand pane."""

    item_requested = Signal(str)
    #: The whole article is wanted, which may need translating.
    full_requested = Signal(str)
    star_changed = Signal(str, bool)
    unread_requested = Signal()

    def __init__(
        self,
        db: Database,
        theme: Theme,
        source_names: Mapping[str, str],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("detail-pane")
        self._db = db
        self._theme = theme
        self._names = source_names
        self._details: ItemDetails | None = None
        self._waiting = False

        self._modes = QButtonGroup(self)
        bar = QHBoxLayout()
        bar.setContentsMargins(12, 8, 12, 4)
        for number, mode in enumerate(Mode):
            button = QPushButton(mode.value)
            button.setCheckable(True)
            self._modes.addButton(button, number)
            bar.addWidget(button)
        self._modes.button(0).setChecked(True)
        self._modes.idClicked.connect(self._on_mode)
        bar.addStretch()
        self._star = self._button("☆ Star", "Star or unstar (S)", self.toggle_star)
        self._actions = [
            *self._modes.buttons(),
            self._star,
            self._button("Mark unread", "Mark as unread (U)", self.unread_requested.emit),
            self._button("Copy link", "Copy the address of the page", self.copy_link),
            self._button("Open in browser", "Open the page (O)", self.open_in_browser),
        ]
        for button in self._actions[len(Mode) :]:
            bar.addWidget(button)

        self._text = QTextBrowser()
        self._text.setOpenLinks(False)
        self._text.anchorClicked.connect(self._on_link)
        self._notes = QPlainTextEdit()
        self._notes.setPlaceholderText("Your notes about this item")
        self._notes.setAccessibleName("Notes")
        self._notes.setMaximumHeight(76)
        self._notes_timer = QTimer(self)
        self._notes_timer.setSingleShot(True)
        self._notes_timer.setInterval(NOTES_DELAY_MS)
        self._notes_timer.timeout.connect(self.save_notes)
        self._notes.textChanged.connect(self._notes_timer.start)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(bar)
        layout.addWidget(self._text, 1)
        notes = QVBoxLayout()
        notes.setContentsMargins(12, 0, 12, 10)
        notes.addWidget(self._notes)
        layout.addLayout(notes)
        self._show_placeholder()

    @staticmethod
    def _button(text: str, tip: str, action: object) -> QPushButton:
        button = QPushButton(text)
        button.setToolTip(tip)
        button.clicked.connect(lambda: action())  # type: ignore[operator]
        return button

    @property
    def item_id(self) -> str | None:
        return self._details.row["id"] if self._details else None

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self._render()

    def show_item(self, item_id: str, *, waiting: bool) -> None:
        """Show what is stored about another item. ``waiting`` for the rest."""
        self.save_notes()
        self._details = load_details(self._db, item_id)
        self._waiting = waiting
        self._modes.button(0).setChecked(True)
        self._notes.blockSignals(True)
        self._notes.setPlainText(self._details.row["notes"])
        self._notes.blockSignals(False)
        for widget in (*self._actions, self._notes):
            widget.setEnabled(True)
        self._render()
        self._text.verticalScrollBar().setValue(0)

    def completed(self, item_id: str, problems: Sequence[str]) -> None:
        """More has been stored about an item."""
        if item_id == self.item_id:
            self._details = load_details(self._db, item_id, problems)
            self._waiting = False
            self._render()

    def copy_link(self) -> None:
        if self._details:
            QGuiApplication.clipboard().setText(self._details.row["url"])

    def open_in_browser(self) -> None:
        if self._details:
            open_url(QUrl(self._details.row["url"]), self)

    def toggle_star(self) -> None:
        if self._details:
            item_id, starred = self._details.row["id"], not self._details.row["is_starred"]
            set_starred(self._db, item_id, starred)
            self._details.row = self._db.get_item(item_id)
            self._show_star()
            self.star_changed.emit(item_id, starred)

    def save_notes(self) -> None:
        self._notes_timer.stop()
        notes = self._notes.toPlainText()
        if self._details and notes != self._details.row["notes"]:
            set_notes(self._db, self._details.row["id"], notes)
            self._details.row = self._db.get_item(self._details.row["id"])

    def _mode(self) -> Mode:
        return list(Mode)[self._modes.checkedId()]

    def _on_mode(self) -> None:
        if self._details and self._mode() is Mode.FULL:
            row = self._details.row
            if row["translated_with"] and row["full_text"] and not row["full_text_en"]:
                self._waiting = True
                self.full_requested.emit(row["id"])
        self._render()

    def _on_link(self, url: QUrl) -> None:
        if url.scheme() == "item":
            self.item_requested.emit(url.path())
        else:
            open_url(url, self)

    def _show_star(self) -> None:
        starred = bool(self._details and self._details.row["is_starred"])
        self._star.setText("★ Starred" if starred else "☆ Star")

    def _render(self) -> None:
        if not self._details:
            self._show_placeholder()
            return
        self._show_star()
        position = self._text.verticalScrollBar().value()
        self._text.setHtml(
            render(self._details, self._mode(), self._theme, self._names, waiting=self._waiting)
        )
        self._text.verticalScrollBar().setValue(position)

    def _show_placeholder(self) -> None:
        for widget in (*self._actions, self._notes):
            widget.setEnabled(False)
        self._text.setHtml(
            f"<div style='color:{self._theme.muted}'><p><br>Select a story to read it.</p>"
            "<p>Keys: J and K next and previous, O open in the browser, S star, U unread, "
            "R refresh, / search.</p></div>"
        )


def is_download(url: QUrl) -> bool:
    """Whether a link leads straight to a program, script, archive or document with macros."""
    return PurePosixPath(url.path().lower()).suffix in RISKY_FILES


def open_url(url: QUrl, parent: QWidget | None = None) -> None:
    """Links come from third parties: only web pages are opened without asking."""
    if url.scheme() not in ("http", "https"):
        return
    if is_download(url):
        question = (
            f"This link downloads a file:\n\n{url.toDisplayString()}\n\n"
            "Nobody has checked it and it may be harmful. Open it in the browser anyway?"
        )
        buttons = QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        answer = QMessageBox.warning(
            parent, "Download", question, buttons, QMessageBox.StandardButton.No
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
    QDesktopServices.openUrl(url)
