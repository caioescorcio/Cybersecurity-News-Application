"""The panel that chooses which stories are listed.

Its state is a small dictionary with only what is not at its default. That is
what a saved view stores, and what the dashboard sends to show some stories.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime, time, timedelta
from typing import Any

from PySide6.QtCore import QDate, QStringListModel, Qt, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QCompleter,
    QDateEdit,
    QDoubleSpinBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSlider,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from cyberwatch.core.models import (
    LANGUAGE_NAMES,
    Category,
    Country,
    ItemType,
    Level,
    Purpose,
    SourceConfig,
)
from cyberwatch.core.query import ENTITY_KINDS, ItemFilter
from cyberwatch.ui.flags import flag

State = dict[str, Any]
Option = tuple[str, str, QIcon | None]

COUNTRY_NAMES = {
    Country.FR: "France", Country.DE: "Germany", Country.UK: "United Kingdom",
    Country.US: "United States", Country.BR: "Brazil", Country.CN: "China",
    Country.CA: "Canada", Country.INTL: "International",
}  # fmt: skip
CATEGORY_NAMES = {
    Category.GOV_CERT: "Government and CERT", Category.VENDOR_ADVISORY: "Vendor advisories",
    Category.NEWS: "News", Category.EXPLOIT: "Exploits", Category.VULN_DB: "Vulnerability databases",
    Category.THREAT_INTEL: "Threat intelligence", Category.BLOG: "Blogs",
}  # fmt: skip
_ENTITY_TITLES = {
    "target-country": "Targeted country", "weakness": "Weakness", "platform": "Platform",
    "sector": "Sector", "actor": "Threat actor", "malware": "Malware",
}  # fmt: skip
#: Days of each period. "custom" uses the two dates instead.
_PERIODS = (
    ("Any time", None),
    ("Last 24 hours", 1),
    ("Last 7 days", 7),
    ("Last 30 days", 30),
    ("Between two dates", "custom"),
)
_SHOW = {
    "unread": ("Unread", "unread_only"),
    "starred": ("Starred", "starred_only"),
    "notes": ("With notes", "notes_only"),
    "watchlist": ("On my watchlist", "watchlist_only"),
    "kev": ("In CISA KEV (exploited)", "kev_only"),
    "exploit": ("With a public exploit", "exploit_only"),
    "patch": ("With a patch", "patch_only"),
    "translated": ("Translated", "translated_only"),
}
TYPING_DELAY_MS = 300
#: More boxes than this are hard to read. The search box finds the rest.
MAX_OPTIONS = 40


def to_filter(
    state: Mapping[str, Any], text: str, sources: Iterable[SourceConfig], now: datetime
) -> ItemFilter:
    """The conditions that a state stands for."""
    since = until = None
    if (period := state.get("period")) == "custom":
        since = _midnight(date.fromisoformat(state["from"]))
        until = _midnight(date.fromisoformat(state["to"]) + timedelta(days=1))
    elif period:
        since = now - timedelta(days=period)
    categories = state.get("categories")
    show = state.get("show", ())
    return ItemFilter(
        text=text,
        levels=frozenset(state.get("levels", ())),
        item_types=frozenset(state.get("types", ())),
        countries=frozenset(state.get("countries", ())),
        sources=frozenset(state.get("sources", ())),
        category_sources=(
            frozenset(s.id for s in sources if s.category in categories) if categories else None
        ),
        languages=frozenset(state.get("languages", ())),
        entities=frozenset((k, v) for k in ENTITY_KINDS for v in state.get(k, ())),
        product=state.get("product", ""),
        min_score=state.get("min_score", 0),
        since=since,
        until=until,
        by_fetch_date=state.get("by_fetch_date", False),
        cvss=tuple(state["cvss"]) if "cvss" in state else None,
        epss=tuple(x / 100 for x in state["epss"]) if "epss" in state else None,
        **{field: key in show for key, (_, field) in _SHOW.items()},
    )


def _midnight(day: date) -> datetime:
    """The start of a day on the user's clock."""
    return datetime.combine(day, time()).astimezone()


class Section(QWidget):
    """A group of filters that can be folded away."""

    def __init__(self, title: str, *, opened: bool = False) -> None:
        super().__init__()
        self._title = title
        self._header = QToolButton(text=title)
        self._header.setObjectName("section")
        self._header.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._header.setCursor(Qt.CursorShape.PointingHandCursor)
        self._header.clicked.connect(lambda: self.set_open(self._body.isHidden()))
        self._body = QWidget()
        self.content = QVBoxLayout(self._body)
        self.content.setContentsMargins(12, 0, 0, 8)
        self.content.setSpacing(5)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        layout.addWidget(self._header)
        layout.addWidget(self._body)
        self.set_open(opened)

    def set_open(self, opened: bool) -> None:
        self._body.setVisible(opened)
        self._header.setArrowType(
            Qt.ArrowType.DownArrow if opened else Qt.ArrowType.RightArrow
        )

    def show_count(self, count: int) -> None:
        """Tell how many filters are on, which matters when it is folded."""
        self._header.setText(f"{self._title} ({count})" if count else self._title)


class CheckSection(Section):
    """A section where each box accepts one more value."""

    changed = Signal()

    def __init__(
        self, title: str, options: Iterable[Option] = (), *, opened: bool = False
    ) -> None:
        super().__init__(title, opened=opened)
        self._boxes: dict[str, QCheckBox] = {}
        self._options: list[tuple[str, str]] = []
        self.set_options(options)

    def set_options(self, options: Iterable[Option]) -> None:
        """Offer other values. Those that are checked stay, even if they are gone."""
        options = list(options)
        checked = self.values()
        offered = {str(value) for value, _, _ in options}
        options += [(value, value, None) for value in sorted(checked - offered)]
        signature = [(str(value), label) for value, label, _ in options]
        if signature == self._options:
            return
        self._options = signature
        for box in self._boxes.values():
            self.content.removeWidget(box)
            box.deleteLater()
        self._boxes = {}
        for value, label, icon in options:
            box = QCheckBox(label.replace("&", "&&"))
            if icon:
                box.setIcon(icon)
            box.setChecked(str(value) in checked)
            box.toggled.connect(self._on_toggled)
            self._boxes[str(value)] = box
            self.content.addWidget(box)
        self.setVisible(bool(options))

    def values(self) -> frozenset[str]:
        return frozenset(v for v, box in self._boxes.items() if box.isChecked())

    def restore(self, values: Iterable[str]) -> None:
        wanted = {str(v) for v in values}
        if missing := wanted - self._boxes.keys():
            current = [(v, label, None) for v, label in self._options]
            self.set_options([*current, *((v, v, None) for v in sorted(missing))])
        for value, box in self._boxes.items():
            box.setChecked(value in wanted)
        if wanted:
            self.set_open(True)

    def _on_toggled(self) -> None:
        self.show_count(len(self.values()))
        self.changed.emit()


class RangeSection(Section):
    """A section with a lowest and a highest value, both included."""

    changed = Signal()

    def __init__(self, title: str, maximum: float, *, step: float, suffix: str = "") -> None:
        super().__init__(title)
        self._maximum = maximum
        row = QHBoxLayout()
        self._ends: list[QDoubleSpinBox] = []
        for label, value in (("From", 0.0), ("to", maximum)):
            end = QDoubleSpinBox(decimals=1, maximum=maximum, singleStep=step, suffix=suffix)
            end.setValue(value)
            end.setAccessibleName(f"{title}, {label.lower()}")
            end.setKeyboardTracking(False)
            end.valueChanged.connect(self._on_changed)
            self._ends.append(end)
            row.addWidget(QLabel(label))
            row.addWidget(end, 1)
        self.content.addLayout(row)

    def limits(self) -> list[float] | None:
        low, high = (end.value() for end in self._ends)
        return None if (low, high) == (0, self._maximum) else [low, high]

    def restore(self, limits: Sequence[float] | None) -> None:
        for end, value in zip(self._ends, limits or (0, self._maximum), strict=True):
            end.setValue(value)
        if limits:
            self.set_open(True)

    def _on_changed(self) -> None:
        self.show_count(int(self.limits() is not None))
        self.changed.emit()


class DateSection(Section):
    changed = Signal()

    def __init__(self) -> None:
        super().__init__("Date", opened=True)
        self._periods = QButtonGroup(self)
        for number, (label, _) in enumerate(_PERIODS):
            button = QRadioButton(label)
            self._periods.addButton(button, number)
            self.content.addWidget(button)
        self._periods.button(0).setChecked(True)
        today = QDate.currentDate()
        self._ends = [QDateEdit(today.addDays(-7)), QDateEdit(today)]
        self._dates = QWidget()
        row = QVBoxLayout(self._dates)
        row.setContentsMargins(20, 0, 0, 0)
        for end, name in zip(self._ends, ("First day", "Last day"), strict=True):
            end.setCalendarPopup(True)
            end.setAccessibleName(name)
            end.dateChanged.connect(self._on_changed)
            row.addWidget(end)
        self._dates.hide()
        self.content.addWidget(self._dates)
        self._by_fetch = QCheckBox("Use the date it was fetched")
        self.content.addWidget(self._by_fetch)
        self._periods.idToggled.connect(lambda _, checked: checked and self._on_changed())
        self._by_fetch.toggled.connect(self._on_changed)

    def state(self) -> State:
        period = _PERIODS[self._periods.checkedId()][1]
        if not period:
            return {}
        state: State = {"period": period}
        if period == "custom":
            first, last = sorted(end.date().toPython() for end in self._ends)
            state |= {"from": first.isoformat(), "to": last.isoformat()}
        if self._by_fetch.isChecked():
            state["by_fetch_date"] = True
        return state

    def restore(self, state: Mapping[str, Any]) -> None:
        periods = [period for _, period in _PERIODS]
        period = state.get("period")
        self._periods.button(periods.index(period) if period in periods else 0).setChecked(True)
        if period == "custom":
            for end, key in zip(self._ends, ("from", "to"), strict=True):
                end.setDate(QDate.fromString(state[key], Qt.DateFormat.ISODate))
        self._by_fetch.setChecked(state.get("by_fetch_date", False))

    def _on_changed(self) -> None:
        state = self.state()
        self._dates.setVisible(state.get("period") == "custom")
        self.show_count(int(bool(state)))
        self.changed.emit()


class FiltersPanel(QScrollArea):
    changed = Signal()

    def __init__(self, sources: Sequence[SourceConfig], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sources: list[SourceConfig] = []
        self._quiet = False
        self._checks: dict[str, CheckSection] = {
            "levels": CheckSection(
                "Level", [(x, x.capitalize(), None) for x in Level], opened=True
            ),
            "show": CheckSection(
                "Show only", [(k, label, None) for k, (label, _) in _SHOW.items()], opened=True
            ),
            "types": CheckSection("Type", [(t, t.label, None) for t in ItemType]),
            "countries": CheckSection(
                "Source country", [(c, COUNTRY_NAMES[c], QIcon(flag(c, 2.0))) for c in Country]
            ),
            "categories": CheckSection(
                "Source category", [(c, name, None) for c, name in CATEGORY_NAMES.items()]
            ),
            "sources": CheckSection("Source"),
            "languages": CheckSection("Original language"),
            **{kind: CheckSection(title) for kind, title in _ENTITY_TITLES.items()},
        }
        self._score = QSlider(Qt.Orientation.Horizontal, maximum=100, pageStep=5)
        self._score.setAccessibleName("Lowest score")
        self._score_label = QLabel()
        self._checks["levels"].content.addWidget(self._score_label)
        self._checks["levels"].content.addWidget(self._score)
        self._dates = DateSection()
        self._cvss = RangeSection("CVSS", 10, step=0.5)
        self._epss = RangeSection("EPSS", 100, step=5, suffix=" %")
        self._product = QLineEdit(placeholderText="Such as Cisco or FortiOS")
        self._product.setAccessibleName("Vendor or product")
        self._product.setClearButtonEnabled(True)
        self._names = QStringListModel(self)
        completer = QCompleter(self._names, self)
        completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self._product.setCompleter(completer)
        self._product_section = Section("Vendor or product", opened=True)
        self._product_section.content.addWidget(self._product)

        self.views = QToolButton(text="Views")
        self.views.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.views.setToolTip("Save these filters, or use saved ones")
        self._reset = QPushButton("Clear")
        self._reset.setEnabled(False)
        self._reset.clicked.connect(self.clear)

        self._build()
        self._typing = QTimer(self)
        self._typing.setSingleShot(True)
        self._typing.setInterval(TYPING_DELAY_MS)
        self._typing.timeout.connect(self._emit)
        self._score.valueChanged.connect(self._on_score)
        self._product.textChanged.connect(lambda: self._typing.start())
        for section in (*self._checks.values(), self._dates, self._cvss, self._epss):
            section.changed.connect(self._emit)
        self._on_score()
        self._typing.stop()
        self.set_sources(sources)

    def _build(self) -> None:
        content = QWidget()
        content.setObjectName("filters")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(10, 10, 10, 10)
        header = QHBoxLayout()
        header.addWidget(QLabel("<b>Filters</b>"))
        header.addStretch()
        header.addWidget(self.views)
        header.addWidget(self._reset)
        layout.addLayout(header)
        checks = self._checks
        for section in (
            checks["levels"],
            checks["show"],
            self._dates,
            self._product_section,
            checks["types"],
            self._cvss,
            self._epss,
            checks["weakness"],
            checks["platform"],
            checks["target-country"],
            checks["sector"],
            checks["actor"],
            checks["malware"],
            checks["countries"],
            checks["categories"],
            checks["sources"],
            checks["languages"],
        ):
            layout.addWidget(section)
        layout.addStretch()
        self.setWidget(content)
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setMinimumWidth(240)

    # -- What can be chosen ------------------------------------------------

    def set_sources(self, sources: Sequence[SourceConfig]) -> None:
        self._sources = list(sources)
        items = sorted(
            (s for s in sources if s.purpose is Purpose.ITEMS and s.enabled),
            key=lambda s: s.name.lower(),
        )
        self._checks["sources"].set_options((s.id, s.name, None) for s in items)
        self._checks["languages"].set_options(
            (code, LANGUAGE_NAMES.get(code, code), None)
            for code in sorted({s.language for s in items})
        )

    def set_facets(self, facets: Mapping[str, Sequence[str]], products: Sequence[str]) -> None:
        """Offer the entities that the stored items talk about."""
        for kind, values in facets.items():
            self._checks[kind].set_options(
                (v, v[:1].upper() + v[1:], None) for v in values[:MAX_OPTIONS]
            )
        if not self._product.hasFocus() and self._names.stringList() != list(products):
            self._names.setStringList(list(products))

    # -- What is chosen ----------------------------------------------------

    def state(self) -> State:
        state: State = {
            key: sorted(values)
            for key, section in self._checks.items()
            if (values := section.values())
        }
        state |= self._dates.state()
        if product := self._product.text().strip():
            state["product"] = product
        if score := self._score.value():
            state["min_score"] = score
        for key, section in (("cvss", self._cvss), ("epss", self._epss)):
            if limits := section.limits():
                state[key] = limits
        return state

    def restore(self, state: Mapping[str, Any]) -> None:
        """Choose exactly this. One change is announced, not one for each control."""
        self._quiet = True
        for key, section in self._checks.items():
            section.restore(state.get(key, ()))
        self._dates.restore(state)
        self._product.setText(state.get("product", ""))
        self._score.setValue(state.get("min_score", 0))
        self._cvss.restore(state.get("cvss"))
        self._epss.restore(state.get("epss"))
        self._quiet = False
        self._typing.stop()
        self._emit()

    def clear(self) -> None:
        self.restore({})

    def current(self, text: str = "") -> ItemFilter:
        return to_filter(self.state(), text, self._sources, datetime.now().astimezone())

    def _on_score(self) -> None:
        score = self._score.value()
        self._score_label.setText(f"Score of {score} or more" if score else "Any score")
        self._typing.start()  # Not at every step of the slider.

    def _emit(self) -> None:
        if not self._quiet:
            self._product_section.show_count(int(bool(self._product.text().strip())))
            self._reset.setEnabled(bool(self.state()))
            self.changed.emit()
