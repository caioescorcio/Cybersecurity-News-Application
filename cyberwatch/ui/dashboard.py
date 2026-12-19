"""An overview of what is going on. Everything in it leads to its stories."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

import pyqtgraph as pg
from PySide6.QtCore import QPointF, Qt, Signal
from PySide6.QtGui import QColor, QWheelEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from cyberwatch.core.stats import CVE_DAYS, TREND_DAYS, Stats, TopCve
from cyberwatch.ui.theme import Theme

_BAR_WIDTH = 0.62
_ROW_HEIGHT = 26


class _Chart(pg.PlotWidget):
    """A still chart: no panning or zooming, which would only get in the way."""

    clicked = Signal(int)

    def __init__(self, name: str) -> None:
        super().__init__()
        self._name = name
        self._bars: pg.BarGraphItem | None = None
        self.setMouseEnabled(False, False)
        self.setMenuEnabled(False)
        self.hideButtons()
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.scene().sigMouseMoved.connect(self._on_move)
        self.scene().sigMouseClicked.connect(self._on_click)

    def wheelEvent(self, event: QWheelEvent) -> None:  # noqa: N802
        event.ignore()  # Scrolls the page instead.

    def index_at(self, point: QPointF) -> int:
        """The bar at a point of the scene, or -1. The whole row or column counts."""
        raise NotImplementedError

    def describe(self, index: int) -> str:
        raise NotImplementedError

    def _restyle(self, theme: Theme) -> None:
        self.clear()
        self.setBackground(theme.card)
        for side in ("left", "bottom"):
            axis = self.getAxis(side)
            axis.setTextPen(theme.muted)
            axis.setPen(theme.border)
            axis.setStyle(tickLength=0)

    def _on_move(self, point: QPointF) -> None:
        index = self.index_at(point)
        self.setToolTip(self.describe(index) if index >= 0 else "")
        clickable = index >= 0
        self.setCursor(
            Qt.CursorShape.PointingHandCursor if clickable else Qt.CursorShape.ArrowCursor
        )

    def _on_click(self, event: object) -> None:
        if (index := self.index_at(event.scenePos())) >= 0:  # type: ignore[attr-defined]
            self.clicked.emit(index)


class RankingChart(_Chart):
    """Horizontal bars with their names and values, the longest first."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.rows: list[tuple[str, int]] = []
        self.invertY(True)
        self.hideAxis("bottom")

    def show_rows(self, rows: Sequence[tuple[str, int]], theme: Theme) -> None:
        self.rows = list(rows)
        self._restyle(theme)
        self.setFixedHeight(max(3, len(rows)) * _ROW_HEIGHT + 12)
        self.setAccessibleName(self._name)
        self.setAccessibleDescription(", ".join(f"{n}: {v}" for n, v in rows) or "No data")
        if not rows:
            return
        axis = self.getAxis("left")
        axis.setTicks([[(i, _short(name)) for i, (name, _) in enumerate(rows)]])
        axis.setTextPen(theme.text)
        axis.setPen(pg.mkPen(None))
        top = max(value for _, value in rows)
        self.addItem(
            pg.BarGraphItem(
                x0=0,
                y=list(range(len(rows))),
                width=[value for _, value in rows],
                height=_BAR_WIDTH,
                pen=pg.mkPen(None),
                brush=theme.accent,
            )
        )
        for i, (_, value) in enumerate(rows):
            label = pg.TextItem(f"{value:,}", color=theme.muted, anchor=(0, 0.5))
            label.setPos(value, i)
            self.addItem(label, ignoreBounds=True)
        self.setXRange(0, top * 1.15, padding=0)  # Room for the longest value.
        self.setYRange(-0.5, len(rows) - 0.5, padding=0)

    def index_at(self, point: QPointF) -> int:
        row = round(self.getPlotItem().vb.mapSceneToView(point).y())
        return row if 0 <= row < len(self.rows) else -1

    def describe(self, index: int) -> str:
        name, value = self.rows[index]
        return f"{name}: {value:,} {'story' if value == 1 else 'stories'}"


class TrendChart(_Chart):
    """One column for each day."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.days: list[tuple[date, int]] = []
        self.setFixedHeight(190)

    def show_days(self, days: Sequence[tuple[date, int]], theme: Theme) -> None:
        self.days = list(days)
        self._restyle(theme)
        self.setAccessibleName(self._name)
        self.setAccessibleDescription(", ".join(f"{d:%d %b}: {n}" for d, n in days))
        ticks = [(i, f"{d:%d %b}") for i, (d, _) in enumerate(days) if (len(days) - 1 - i) % 5 == 0]
        self.getAxis("bottom").setTicks([ticks])
        self.getAxis("left").setPen(pg.mkPen(None))
        self.showGrid(y=True, alpha=0.15)
        self.addItem(
            pg.BarGraphItem(
                x=list(range(len(days))),
                height=[n for _, n in days],
                width=_BAR_WIDTH,
                pen=pg.mkPen(None),
                brush=theme.accent,
            )
        )
        self.setXRange(-0.6, len(days) - 0.4, padding=0)
        self.setYRange(0, max(4, max((n for _, n in days), default=0)) * 1.08, padding=0)

    def index_at(self, point: QPointF) -> int:
        box = self.getPlotItem().vb
        if not box.sceneBoundingRect().contains(point):
            return -1
        day = round(box.mapSceneToView(point).x())
        return day if 0 <= day < len(self.days) else -1

    def describe(self, index: int) -> str:
        day, count = self.days[index]
        return f"{day:%A %d %B}: {count:,} {'story' if count == 1 else 'stories'}"


class Tile(QPushButton):
    """One number, and what it counts."""

    def __init__(self, caption: str) -> None:
        super().__init__()
        self.setObjectName("tile")
        self._caption = caption
        self._number = QLabel("0")
        self._number.setObjectName("tile-number")
        label = QLabel(caption)
        label.setObjectName("muted")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)
        for widget in (self._number, label):
            widget.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            layout.addWidget(widget)
        self.setMinimumHeight(84)

    def show_number(self, value: int) -> None:
        self._number.setText(f"{value:,}")
        self.setAccessibleName(f"{self._caption}: {value:,}")


class Dashboard(QScrollArea):
    #: Filters (see ``filters_panel``) and a text to search for.
    stories_requested = Signal(dict, str)

    def __init__(self, theme: Theme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = theme
        self._stats: Stats | None = None
        self._cves: list[TopCve] = []
        self.setWidgetResizable(True)
        content = QWidget()
        content.setObjectName("dashboard")
        self.setWidget(content)
        self._layout = QVBoxLayout(content)
        self._layout.setContentsMargins(20, 16, 20, 20)
        self._layout.setSpacing(14)

        self._tiles: list[Tile] = []
        row = QHBoxLayout()
        row.setSpacing(14)
        for caption, state in (
            ("Stories in the last 24 hours", {"period": 1}),
            ("Stories in the last 7 days", {"period": 7}),
            ("Critical in the last 7 days", {"period": 7, "levels": ["critical"]}),
            ("CVEs added to CISA KEV in 7 days", {"period": 7, "show": ["kev"]}),
        ):
            tile = Tile(caption)
            tile.clicked.connect(lambda _=False, s=state: self.stories_requested.emit(s, ""))
            self._tiles.append(tile)
            row.addWidget(tile, 1)
        self._layout.addLayout(row)

        self._trend = TrendChart(f"Critical and high stories, last {TREND_DAYS} days")
        self._trend.clicked.connect(self._on_day)
        self._layout.addWidget(
            _card(
                self._trend,
                self._trend._name,
                "Feeds only go back a few days, so this fills up as CyberWatch is used.",
            )
        )
        self._vendors = RankingChart(f"Vendors with most stories, last {TREND_DAYS} days")
        self._vendors.clicked.connect(
            lambda i: self._on_bar({"product": self._vendors.rows[i][0]})
        )
        self._attacked = RankingChart(f"Countries in stories of attacks, last {TREND_DAYS} days")
        self._attacked.clicked.connect(
            lambda i: self._on_bar({"target-country": [self._attacked.rows[i][0]]})
        )
        grid = QGridLayout()
        grid.setSpacing(14)
        for column, chart in enumerate((self._vendors, self._attacked)):
            grid.addWidget(_card(chart, chart._name), 0, column)
            grid.setColumnStretch(column, 1)
        self._layout.addLayout(grid)
        self._table = self._build_table()
        self._layout.addWidget(_card(self._table, f"Top CVEs, last {CVE_DAYS} days"))
        self._layout.addStretch()

    def _build_table(self) -> QTableWidget:
        table = QTableWidget(0, 6)
        table.setHorizontalHeaderLabels(["CVE", "CVSS", "EPSS", "CISA KEV", "Items", "Story"])
        table.verticalHeader().hide()
        table.setShowGrid(False)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        table.cellClicked.connect(lambda row, _: self._on_cve(row))
        table.cellActivated.connect(lambda row, _: self._on_cve(row))
        return table

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        if self._stats:
            self.show_stats(self._stats)

    def show_stats(self, stats: Stats) -> None:
        self._stats = stats
        numbers = (
            stats.last_day,
            stats.last_week,
            stats.critical_last_week,
            stats.kev_last_week,
        )
        for tile, number in zip(self._tiles, numbers, strict=True):
            tile.show_number(number)
        self._trend.show_days(stats.trend, self._theme)
        self._vendors.show_rows(stats.vendors, self._theme)
        self._attacked.show_rows(stats.attacked, self._theme)
        self._cves = stats.cves
        self._table.setRowCount(len(stats.cves))
        for row, cve in enumerate(stats.cves):
            cells = (
                cve.id,
                f"{cve.cvss:.1f}" if cve.cvss is not None else "–",
                f"{cve.epss:.1%}" if cve.epss is not None else "–",
                "Exploited" if cve.in_kev else "",
                str(cve.items),
                cve.title,
            )
            for column, text in enumerate(cells):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text if column == 5 else "")
                if column == 3:
                    cell.setForeground(QColor(self._theme.danger))
                self._table.setItem(row, column, cell)
        height = self._table.horizontalHeader().sizeHint().height() + 4
        self._table.resizeRowsToContents()
        height += sum(self._table.rowHeight(r) for r in range(len(stats.cves)))
        self._table.setFixedHeight(max(height, 60))

    def _on_day(self, index: int) -> None:
        day = self._trend.days[index][0].isoformat()
        levels = ["critical", "high"]
        state = {"levels": levels, "period": "custom", "from": day, "to": day}
        self.stories_requested.emit(state, "")

    def _on_bar(self, state: dict[str, object]) -> None:
        self.stories_requested.emit({"period": TREND_DAYS, **state}, "")

    def _on_cve(self, row: int) -> None:
        self.stories_requested.emit({}, self._cves[row].id)


def _card(widget: QWidget, title: str, note: str = "") -> QFrame:
    card = QFrame()
    card.setObjectName("card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(14, 10, 14, 10)
    heading = QLabel(title)
    heading.setObjectName("card-title")
    layout.addWidget(heading)
    if note:
        explanation = QLabel(note)
        explanation.setObjectName("muted")
        layout.addWidget(explanation)
    layout.addWidget(widget)
    layout.addStretch()
    return card


def _short(name: str, limit: int = 24) -> str:
    return name if len(name) <= limit else name[: limit - 1] + "…"
