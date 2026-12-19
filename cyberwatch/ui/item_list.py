"""The list of stories, drawn as cards."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from html import escape
from typing import Any

from PySide6.QtCore import (
    QAbstractListModel,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    QPoint,
    QRect,
    QSize,
    Qt,
    Signal,
)
from PySide6.QtGui import QColor, QFocusEvent, QFont, QFontMetrics, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QListView,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QWidget,
)

from cyberwatch.core.models import LANGUAGE_NAMES, ItemType, Level
from cyberwatch.core.query import Story
from cyberwatch.ui.flags import HEIGHT as FLAG_HEIGHT
from cyberwatch.ui.flags import WIDTH as FLAG_WIDTH
from cyberwatch.ui.flags import flag
from cyberwatch.ui.theme import LEVEL_COLORS, Theme

Index = QModelIndex | QPersistentModelIndex
STORY_ROLE = Qt.ItemDataRole.UserRole


def relative_time(moment: datetime, now: datetime | None = None) -> str:
    seconds = ((now or datetime.now(UTC)) - moment).total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 48 * 3600:
        return f"{int(seconds // 3600)} h ago"
    if seconds < 60 * 86400:
        return f"{int(seconds // 86400)} days ago"
    return moment.strftime("%d %b %Y")


def score_tooltip(score: float, details: str) -> str:
    """The factors behind a score, as rich text."""
    rows = "".join(
        f"<tr><td align='right'><b>{f['points']:+.1f}</b>&nbsp;</td>"
        f"<td>{escape(f['name'])}: {escape(f['detail'])}</td></tr>"
        for f in json.loads(details)
    )
    return f"<b>Score {score:.1f} of 100</b><table>{rows}</table>"


def badges(story: Story) -> list[tuple[str, bool]]:
    """Texts of the chips, and whether each one is a reason to hurry."""
    chips: list[tuple[str, bool]] = []
    cves = story.cves
    if any(c.in_kev for c in cves):
        chips.append(("KEV", True))
    if any(
        c.has_exploit_reference or {"metasploit", "exploitdb"} & c.exploit_origins
        for c in cves
    ):
        chips.append(("EXPLOIT", True))
    if cves:
        worst = cves[0]
        chips.append((worst.id + (f"  {worst.cvss}" if worst.cvss else ""), False))
        if more := len(cves) - 1:
            chips.append((f"+{more} CVE{'s' if more > 1 else ''}", False))
        if (epss := max(c.epss or 0 for c in cves)) >= 0.01:
            chips.append((f"EPSS {epss:.0%}", epss >= 0.5))
    if story.translated:
        chips.append((f"from {LANGUAGE_NAMES.get(story.language, story.language)}", False))
    return chips


class StoryModel(QAbstractListModel):
    def __init__(self, source_names: Mapping[str, str], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.source_names = source_names
        self._stories: list[Story] = []

    def set_stories(self, stories: list[Story]) -> None:
        self.beginResetModel()
        self._stories = stories
        self.endResetModel()

    def story(self, row: int) -> Story | None:
        return self._stories[row] if 0 <= row < len(self._stories) else None

    def row_of(self, cluster_id: str) -> int:
        """Row of a story, or -1. Its best item may have changed meanwhile."""
        return next((i for i, s in enumerate(self._stories) if s.cluster_id == cluster_id), -1)

    def touch(self, row: int) -> None:
        """Redraw a row whose story was modified."""
        index = self.index(row)
        self.dataChanged.emit(index, index)

    def rowCount(self, parent: Index = QModelIndex()) -> int:  # noqa: B008, N802
        return 0 if parent.isValid() else len(self._stories)

    def data(self, index: Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        story = self.story(index.row())
        if story is None:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return story.title
        if role == Qt.ItemDataRole.AccessibleTextRole:
            state = "" if story.is_read else "Unread. "
            return f"{state}{story.level}, score {story.score:.0f}. {story.title}"
        if role == Qt.ItemDataRole.ToolTipRole:
            return score_tooltip(story.score, story.score_details)
        return story if role == STORY_ROLE else None


class StoryDelegate(QStyledItemDelegate):
    """Draws one card: level and score, title, where it comes from, and badges."""

    _MARGIN, _PADDING, _BADGE = 4, 10, 60

    def __init__(self, theme: Theme, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.theme = theme

    def sizeHint(self, option: QStyleOptionViewItem, index: Index) -> QSize:  # noqa: N802
        line = option.fontMetrics.height()
        return QSize(300, 4 * line + 12 + 2 * (self._PADDING + self._MARGIN))

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: Index) -> None:
        story: Story = index.data(STORY_ROLE)
        theme = self.theme
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        card = option.rect.adjusted(8, self._MARGIN, -8, -self._MARGIN)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        painter.setPen(QColor(theme.accent if selected else theme.border))
        fill = theme.selected if selected else theme.hover if hovered else theme.card
        painter.setBrush(QColor(fill))
        painter.drawRoundedRect(card, 8, 8)

        padding = self._PADDING
        inner = card.adjusted(padding, padding, -padding, -padding)
        self._draw_level(painter, inner, story, option.font)
        inner.setLeft(inner.left() + self._BADGE + padding)

        font = QFont(option.font)
        font.setBold(not story.is_read)
        metrics = QFontMetrics(font)
        painter.setFont(font)
        painter.setPen(QColor(theme.muted if story.is_read and not selected else theme.text))
        for number, line in enumerate(_two_lines(story.title, metrics, inner.width())):
            baseline = inner.top() + metrics.ascent() + number * metrics.height()
            painter.drawText(inner.left(), baseline, line)

        painter.setFont(option.font)
        line_height = metrics.height()
        top = inner.top() + 2 * line_height + 4
        origin = QRect(inner.left(), top, inner.width(), line_height)
        self._draw_origin(painter, origin, story, index)
        self._draw_chips(
            painter, QPoint(inner.left(), top + line_height + 5), inner.right(), story
        )
        painter.restore()

    def _draw_level(self, painter: QPainter, area: QRect, story: Story, font: QFont) -> None:
        background, text = LEVEL_COLORS[Level(story.level)]
        badge = QRect(area.left(), area.top(), self._BADGE, area.height())
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(background))
        painter.drawRoundedRect(badge, 6, 6)
        painter.setPen(QColor(text))
        big, small = QFont(font), QFont(font)
        big.setPointSizeF(font.pointSizeF() * 1.5)
        big.setBold(True)
        small.setPointSizeF(font.pointSizeF() * 0.8)
        middle = badge.center().y()
        painter.setFont(big)
        painter.drawText(
            QRect(badge.left(), badge.top(), badge.width(), middle - badge.top() + 4),
            Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignBottom,
            f"{story.score:.0f}",
        )
        painter.setFont(small)
        painter.drawText(
            QRect(badge.left(), middle + 4, badge.width(), badge.bottom() - middle - 4),
            Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop,
            story.level.upper(),
        )

    def _draw_origin(self, painter: QPainter, area: QRect, story: Story, index: Index) -> None:
        ratio = painter.device().devicePixelRatioF()
        offset = (area.height() - FLAG_HEIGHT) // 2
        painter.drawPixmap(area.left(), area.top() + offset, flag(story.country, ratio))
        model = index.model()
        names = model.source_names if isinstance(model, StoryModel) else {}
        parts = [
            names.get(story.source_id, story.source_id),
            relative_time(story.date),
            ItemType(story.item_type).label,
        ]
        if story.others:
            parts.append(f"+{story.others} related")
        if story.is_starred:
            parts.insert(0, "★")
        painter.setPen(QColor(self.theme.muted))
        area.setLeft(area.left() + FLAG_WIDTH + 7)
        text = painter.fontMetrics().elidedText(
            "  ·  ".join(parts), Qt.TextElideMode.ElideRight, area.width()
        )
        painter.drawText(area, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)

    def _draw_chips(self, painter: QPainter, at: QPoint, right: int, story: Story) -> None:
        metrics = painter.fontMetrics()
        theme = self.theme
        for text, important in badges(story):
            width = metrics.horizontalAdvance(text) + 14
            if at.x() + width > right:
                break
            chip = QRect(at.x(), at.y(), width, metrics.height() + 2)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.danger_chip if important else theme.border))
            painter.drawRoundedRect(chip, 5, 5)
            painter.setPen(QColor(theme.danger if important else theme.text))
            painter.drawText(chip, Qt.AlignmentFlag.AlignCenter, text)
            at.setX(chip.right() + 6)


def _two_lines(text: str, metrics: QFontMetrics, width: int) -> list[str]:
    """Wrap a title into at most two lines, the second one shortened if needed."""
    if metrics.horizontalAdvance(text) <= width:
        return [text]
    cut = len(metrics.elidedText(text, Qt.TextElideMode.ElideRight, width)) - 1
    space = text.rfind(" ", 0, cut + 1)
    cut = space if space > cut // 2 else cut  # Chinese has no spaces.
    rest = text[cut:].strip()
    return [text[:cut], metrics.elidedText(rest, Qt.TextElideMode.ElideRight, width)]


class StoryList(QListView):
    """Keeps the selected story selected when the list is loaded again."""

    story_selected = Signal(object)

    def __init__(self, model: StoryModel, theme: Theme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._stories = model
        self._loading = False
        self.delegate = StoryDelegate(theme, self)
        self.setModel(model)
        self.setItemDelegate(self.delegate)
        self.setUniformItemSizes(True)
        self.setMouseTracking(True)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setAccessibleName("Stories")

    def current_story(self) -> Story | None:
        return self._stories.story(self.currentIndex().row())

    def load(self, stories: list[Story], keep: str | None) -> None:
        """Show other stories. ``keep`` is the cluster to leave selected, if present."""
        position = self.verticalScrollBar().value()
        self._loading = True
        self._stories.set_stories(stories)
        row = self._stories.row_of(keep) if keep else -1
        if row >= 0:
            self.setCurrentIndex(self._stories.index(row))
        self._loading = False
        self.verticalScrollBar().setValue(position)

    def step(self, rows: int) -> None:
        """Select the next (1) or previous (-1) story."""
        count = self._stories.rowCount()
        if count:
            current = self.currentIndex().row()
            row = 0 if current < 0 else min(count - 1, max(0, current + rows))
            self.setCurrentIndex(self._stories.index(row))

    def focusInEvent(self, event: QFocusEvent) -> None:  # noqa: N802
        """Qt would make the first story current, which here means reading it."""
        nothing_selected = not self.currentIndex().isValid()
        self._loading = True
        super().focusInEvent(event)
        if nothing_selected:
            self.setCurrentIndex(QModelIndex())
        self._loading = False

    def currentChanged(self, current: QModelIndex, previous: QModelIndex) -> None:  # noqa: N802
        super().currentChanged(current, previous)
        story = self._stories.story(current.row())
        if story and not self._loading:
            self.scrollTo(current)
            self.story_selected.emit(story)
