"""Main PySide6 window for the incremental dashboard."""

from PySide6.QtCore import (
    Property, QAbstractAnimation, QEasingCurve, QObject, QPointF, QPropertyAnimation, QRunnable,
    QThreadPool, Qt, Signal, Slot,
)
from PySide6.QtGui import QBrush, QColor, QMouseEvent, QPainter, QPolygonF, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView, QFrame, QHeaderView, QHBoxLayout, QLabel, QLineEdit,
    QGraphicsOpacityEffect, QMainWindow, QMessageBox, QProgressBar, QPushButton,
    QScrollArea, QSizePolicy, QTabBar,
    QStyledItemDelegate, QStyleOptionViewItem, QTableWidget, QTableWidgetItem,
    QTabWidget, QVBoxLayout, QWidget,
)

from app.analyzers.full_analyzer import analyze_target
from app.models import AnalysisResult
from app.validation import ValidatedTarget, ValidationError, validate_target


COLUMN_PASTELS = (
    "#F6E58D",  # Finding — powder yellow
    "#B9CFD4",  # Observed value — misty blue
    "#C9D3B5",  # Meaning — soft sage
    "#C8BEDA",  # Reading guidance — muted lavender
    "#E8B8A6",  # Learning note — dusty peach
)

GLOSSARY = {
    "IPv4": "Internet Protocol version 4: a 32-bit address displayed as four decimal octets from 0 to 255.",
    "IPv6": "Internet Protocol version 6: a 128-bit address written in hexadecimal groups, created to provide far more addresses.",
    "DNS": "Domain Name System: the distributed naming system that publishes records connecting names to internet services.",
    "TLS": "Transport Layer Security: the protocol that encrypts and authenticates an HTTPS connection.",
    "UTC": "Coordinated Universal Time: the global reference clock used to express time offsets consistently.",
    "ASN": "Autonomous System Number: an identifier for a network organization that exchanges routing information.",
    "HTTPS": "HTTP carried through TLS encryption. It protects the connection but does not judge the truth of the content.",
    "HTTP": "Hypertext Transfer Protocol: the request-and-response language used by web clients and servers.",
    "geolocation": "An approximate database estimate derived from an IP network. It is not a precise physical address.",
    "CDN": "Content Delivery Network: distributed servers that deliver content from locations closer to visitors.",
    "HSTS": "HTTP Strict Transport Security: a header asking compatible browsers to prefer HTTPS for a period of time.",
}


class WorkerSignals(QObject):
    finished = Signal(object)
    failed = Signal(str)
    progress = Signal(str)


class OverviewWorker(QRunnable):
    def __init__(self, target: ValidatedTarget) -> None:
        super().__init__()
        self.target = target
        self.signals = WorkerSignals()

    @Slot()
    def run(self) -> None:
        try:
            self.signals.finished.emit(analyze_target(self.target, self.signals.progress.emit))
        except Exception as exc:
            self.signals.failed.emit(f"Analysis could not finish: {type(exc).__name__}.")


def _hexagon(width: float, height: float, cut: float = 16) -> QPolygonF:
    """Return a wide hexagon suited to dashboard controls."""
    cut = min(cut, width / 4, height / 2)
    return QPolygonF([
        QPointF(cut, 0), QPointF(width - cut, 0),
        QPointF(width, height / 2), QPointF(width - cut, height),
        QPointF(cut, height), QPointF(0, height / 2),
    ])


class HexButton(QPushButton):
    """Angular call-to-action with an explicit hover state."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self._hover_level = 0.0
        self.setMinimumHeight(48)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet("background: transparent; border: none;")
        self._hover_animation = QPropertyAnimation(self, b"hoverLevel", self)
        self._hover_animation.setDuration(170)
        self._hover_animation.setEasingCurve(QEasingCurve.Type.OutCubic)

    def _get_hover_level(self) -> float:
        return self._hover_level

    def _set_hover_level(self, value: float) -> None:
        self._hover_level = value
        self.update()

    hoverLevel = Property(float, _get_hover_level, _set_hover_level)

    def _animate_hover(self, target: float) -> None:
        self._hover_animation.stop()
        self._hover_animation.setStartValue(self._hover_level)
        self._hover_animation.setEndValue(target)
        self._hover_animation.start()

    def enterEvent(self, event) -> None:
        self._animate_hover(1.0)
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._animate_hover(0.0)
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self.isEnabled():
            fill, edge, text = "#666b55", "#777c63", "#aeb096"
        elif self.isDown():
            fill, edge, text = "#d8ca73", "#fff1a3", "#252b21"
        else:
            base = QColor("#f6e58d")
            hover = QColor("#fff4b8")
            level = self._hover_level
            fill_color = QColor(
                round(base.red() + (hover.red() - base.red()) * level),
                round(base.green() + (hover.green() - base.green()) * level),
                round(base.blue() + (hover.blue() - base.blue()) * level),
            )
            fill, edge, text = fill_color, ("#fffbe0" if level > 0.2 else "#f6e58d"), "#30382b"
        polygon = _hexagon(self.width() - 1, self.height() - 1, 18)
        painter.setBrush(fill if isinstance(fill, QColor) else QColor(fill))
        painter.setPen(QColor(edge))
        painter.drawPolygon(polygon)
        font = painter.font()
        font.setBold(True)
        font.setPointSize(10)
        painter.setFont(font)
        painter.setPen(QColor(text))
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.text())


class HexTabBar(QTabBar):
    """Hexagonal navigation tabs with pointer hover feedback."""

    def __init__(self) -> None:
        super().__init__()
        self._hovered = -1
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setDrawBase(False)
        self.setExpanding(False)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        hovered = self.tabAt(event.position().toPoint())
        if hovered != self._hovered:
            self._hovered = hovered
            self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event) -> None:
        self._hovered = -1
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        for index in range(self.count()):
            rect = self.tabRect(index).adjusted(2, 2, -2, -2)
            selected = index == self.currentIndex()
            hovered = index == self._hovered
            fill = "#f6e58d" if selected else ("#59634c" if hovered else "#414a38")
            edge = "#fff2a8" if selected or hovered else "#69735b"
            text = "#252b21" if selected else "#f2e8a9"
            painter.save()
            painter.translate(rect.left(), rect.top())
            painter.setBrush(QColor(fill))
            painter.setPen(QColor(edge))
            painter.drawPolygon(_hexagon(rect.width(), rect.height(), 11))
            painter.setPen(QColor(text))
            font = painter.font()
            font.setBold(selected)
            painter.setFont(font)
            painter.drawText(0, 0, rect.width(), rect.height(), Qt.AlignmentFlag.AlignCenter, self.tabText(index))
            painter.restore()


class FindingCard(QFrame):
    """One observation presented as a short lesson rather than a table row."""

    def __init__(self, finding) -> None:
        super().__init__()
        self.finding = finding
        self.search_text = " ".join((
            finding.label, finding.value, finding.explanation,
            finding.how_to_read, finding.learning_note,
        )).lower()
        self.setObjectName("findingCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 15, 18, 16)
        layout.setSpacing(9)

        top = QHBoxLayout()
        label = QLabel(finding.label.upper())
        label.setObjectName("cardLabel")
        value = QLabel(finding.value)
        value.setObjectName("cardValue")
        value.setWordWrap(True)
        value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        top.addWidget(label)
        top.addStretch(1)
        top.addWidget(value, 2)
        layout.addLayout(top)

        meaning = QLabel(finding.explanation)
        meaning.setObjectName("cardMeaning")
        meaning.setWordWrap(True)
        layout.addWidget(meaning)

        self.details = QWidget()
        details_layout = QVBoxLayout(self.details)
        details_layout.setContentsMargins(0, 4, 0, 0)
        details_layout.setSpacing(8)
        reading = QLabel(f"HOW TO READ IT  /  {finding.how_to_read}")
        reading.setObjectName("cardDetail")
        reading.setWordWrap(True)
        note = QLabel(f"LEARNING NOTE  /  {finding.learning_note}")
        note.setObjectName("cardNote")
        note.setWordWrap(True)
        details_layout.addWidget(reading)
        details_layout.addWidget(note)
        self.details.hide()
        layout.addWidget(self.details)

        self.explain_button = HexButton("EXPLAIN")
        self.explain_button.setFixedWidth(150)
        self.explain_button.setMinimumHeight(36)
        self.explain_button.clicked.connect(self.toggle_details)
        layout.addWidget(self.explain_button, 0, Qt.AlignmentFlag.AlignRight)

    @Slot()
    def toggle_details(self) -> None:
        expanded = not self.details.isVisible()
        self.details.setVisible(expanded)
        self.explain_button.setText("CLOSE NOTE" if expanded else "EXPLAIN")


class SectionView(QWidget):
    """Searchable vertical collection of learning cards."""

    def __init__(self, section_name: str) -> None:
        super().__init__()
        self.cards: list[FindingCard] = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 14, 14, 14)
        outer.setSpacing(10)

        search_row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText(f"SEARCH {section_name.upper()} FINDINGS")
        self.search.textChanged.connect(self.apply_filter)
        self.count = QLabel("0 FINDINGS")
        self.count.setObjectName("findingCount")
        search_row.addWidget(self.search, 1)
        search_row.addWidget(self.count)
        outer.addLayout(search_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.container = QWidget()
        self.card_layout = QVBoxLayout(self.container)
        self.card_layout.setContentsMargins(0, 0, 4, 0)
        self.card_layout.setSpacing(12)
        self.card_layout.addStretch(1)
        scroll.setWidget(self.container)
        outer.addWidget(scroll, 1)

    def set_findings(self, findings) -> None:
        while self.card_layout.count() > 1:
            item = self.card_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.cards = []
        for finding in findings:
            card = FindingCard(finding)
            self.cards.append(card)
            self.card_layout.insertWidget(self.card_layout.count() - 1, card)
        self.search.clear()
        self.count.setText(f"{len(self.cards)} FINDINGS")

    @Slot(str)
    def apply_filter(self, query: str) -> None:
        needle = query.strip().lower()
        shown = 0
        for card in self.cards:
            visible = not needle or needle in card.search_text
            card.setVisible(visible)
            shown += int(visible)
        self.count.setText(f"{shown} OF {len(self.cards)} FINDINGS" if needle else f"{len(self.cards)} FINDINGS")


class CellPopDelegate(QStyledItemDelegate):
    """Paint the pointed-at cell as a slightly raised tile."""

    def paint(self, painter, option, index) -> None:
        table = self.parent()
        if getattr(table, "_hovered_cell", (-1, -1)) != (index.row(), index.column()):
            super().paint(painter, option, index)
            return

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        shadow = option.rect.adjusted(5, 5, -1, -1)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(40, 46, 35, 105))
        painter.drawRoundedRect(shadow, 4, 4)
        painter.restore()

        raised = QStyleOptionViewItem(option)
        raised.rect = option.rect.adjusted(1, 1, -5, -5)
        raised.backgroundBrush = QBrush(QColor("#fff5b8"))
        super().paint(painter, raised, index)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QColor("#d5bd4f"))
        painter.drawRoundedRect(raised.rect.adjusted(0, 0, -1, -1), 4, 4)
        painter.restore()


class HoverTableWidget(QTableWidget):
    """Highlight the complete row currently beneath the pointer."""

    def __init__(self, rows: int, columns: int) -> None:
        super().__init__(rows, columns)
        self._hovered_row = -1
        self._hovered_cell = (-1, -1)
        self.setMouseTracking(True)
        self.viewport().setMouseTracking(True)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setItemDelegate(CellPopDelegate(self))
        self.cellEntered.connect(self._hover_row)
        self._scroll_target = 0
        self._scroll_animation = QPropertyAnimation(self.verticalScrollBar(), b"value", self)
        self._scroll_animation.setDuration(240)
        self._scroll_animation.setEasingCurve(QEasingCurve.Type.OutCubic)

    def wheelEvent(self, event) -> None:
        delta = event.angleDelta().y()
        if delta == 0:
            super().wheelEvent(event)
            return
        scrollbar = self.verticalScrollBar()
        direction = -1 if delta > 0 else 1
        distance = max(70, min(180, self.viewport().height() // 5))
        base = self._scroll_target if self._scroll_animation.state() == QAbstractAnimation.State.Running else scrollbar.value()
        self._scroll_target = max(scrollbar.minimum(), min(scrollbar.maximum(), base + direction * distance))
        self._scroll_animation.stop()
        self._scroll_animation.setStartValue(scrollbar.value())
        self._scroll_animation.setEndValue(self._scroll_target)
        self._scroll_animation.start()
        event.accept()

    @Slot(int, int)
    def _hover_row(self, row: int, column: int) -> None:
        previous_cell = self._hovered_cell
        self._hovered_cell = (row, column)
        if previous_cell != self._hovered_cell:
            self.viewport().update()
        if row == self._hovered_row:
            return
        self._clear_hover()
        self._hovered_row = row
        hover_brush = QBrush(QColor("#fff2a8"))
        for column in range(self.columnCount()):
            item = self.item(row, column)
            if item is not None:
                item.setBackground(hover_brush)

    def leaveEvent(self, event) -> None:
        self._clear_hover()
        super().leaveEvent(event)

    def _clear_hover(self) -> None:
        if self._hovered_row >= 0:
            for column in range(self.columnCount()):
                item = self.item(self._hovered_row, column)
                if item is not None:
                    item.setBackground(QBrush(QColor(COLUMN_PASTELS[column])))
        self._hovered_row = -1
        self._hovered_cell = (-1, -1)
        self.viewport().update()


class TableSectionView(QWidget):
    """Searchable, readable table retaining the learning-note structure."""

    def __init__(self, section_name: str) -> None:
        super().__init__()
        self._all_rows: list[tuple[str, str, str, str, str]] = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(9)

        top = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText(f"SEARCH {section_name.upper()} FINDINGS")
        self.search.textChanged.connect(self.apply_filter)
        self.count = QLabel("0 FINDINGS")
        self.count.setObjectName("findingCount")
        top.addWidget(self.search, 1)
        top.addWidget(self.count)
        layout.addLayout(top)

        self.table = HoverTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([
            "Topic", "What we found", "What it means", "How to read it", "Good to know",
        ])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for column in range(2, 5):
            self.table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table, 1)
        self._show_empty("Enter a target above and choose DECODE DOMAIN to begin.")

    def set_findings(self, findings) -> None:
        self._all_rows = [
            (item.label, item.value, item.explanation, item.how_to_read, item.learning_note)
            for item in findings
        ]
        self.search.clear()
        self._show_rows(self._all_rows)

    @Slot(str)
    def apply_filter(self, query: str) -> None:
        needle = query.strip().lower()
        rows = [row for row in self._all_rows if not needle or needle in " ".join(row).lower()]
        self._show_rows(rows)

    def _show_rows(self, rows) -> None:
        self.table.clearSpans()
        if not rows:
            message = "No findings match this search." if self._all_rows else "Waiting for analysis results…"
            self._show_empty(message)
            total = len(self._all_rows)
            self.count.setText(f"0 OF {total} FINDINGS" if total else "0 FINDINGS")
            return
        self.table.setRowCount(len(rows))
        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
                item.setBackground(QBrush(QColor(COLUMN_PASTELS[column])))
                matched = [(term, meaning) for term, meaning in GLOSSARY.items() if term.lower() in value.lower()]
                if matched:
                    font = item.font()
                    font.setUnderline(True)
                    item.setFont(font)
                    item.setToolTip("\n\n".join(f"{term}\n{meaning}" for term, meaning in matched))
                self.table.setItem(row_index, column, item)
        self.table.resizeRowsToContents()
        total = len(self._all_rows)
        self.count.setText(f"{len(rows)} OF {total} FINDINGS" if len(rows) != total else f"{total} FINDINGS")

    def _show_empty(self, message: str) -> None:
        self.table.setRowCount(1)
        self.table.setSpan(0, 0, 1, 5)
        item = QTableWidgetItem(message)
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        item.setBackground(QBrush(QColor("#fffbea")))
        item.setForeground(QBrush(QColor("#657153")))
        self.table.setItem(0, 0, item)
        self.table.setRowHeight(0, 76)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("DNS IN DNA")
        self.resize(980, 680)
        self.pool = QThreadPool.globalInstance()
        self._launch_animated = False
        self._tab_animation = None

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(28, 24, 28, 26)
        layout.setSpacing(12)
        eyebrow = QLabel("DOMAIN INFRASTRUCTURE EXPLORER")
        eyebrow.setObjectName("eyebrow")
        title = QLabel("DNS IN DNA")
        title.setObjectName("title")
        subtitle = QLabel("Resolve. Inspect. Understand the infrastructure behind a domain.")
        subtitle.setObjectName("subtitle")
        self.input = QLineEdit()
        self.input.setPlaceholderText("ENTER A DOMAIN, URL, OR TRUSTED LOCAL TARGET  /  example.com")
        self.input.returnPressed.connect(self.start_analysis)
        self.button = HexButton("DECODE DOMAIN")
        self.button.clicked.connect(self.start_analysis)
        self.status = QLabel("SYSTEM READY  —  Enter a permitted target to map its technical DNA.")
        self.status.setObjectName("status")
        self.status.setWordWrap(True)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.hide()

        self.tabs = QTabWidget()
        self.tabs.setTabBar(HexTabBar())
        self.tabs.currentChanged.connect(self.animate_current_tab)
        self.views: dict[str, TableSectionView] = {}
        for name in ("Overview", "DNS", "Network", "Security", "Server", "Performance"):
            view = TableSectionView(name)
            self.views[name] = view
            self.tabs.addTab(view, name)

        layout.addWidget(eyebrow)
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(10)
        layout.addWidget(self.input)
        layout.addWidget(self.button)
        layout.addWidget(self.status)
        layout.addWidget(self.progress)
        layout.addWidget(self.tabs, 1)
        self.setCentralWidget(root)
        self.setStyleSheet("""
            QMainWindow, QWidget {
                background: #30382b;
                color: #fff7c8;
                font-family: "Segoe UI";
            }
            QLabel#title {
                color: #f6e58d;
                font-size: 32px;
                font-weight: 800;
                letter-spacing: 2px;
            }
            QLabel#eyebrow {
                color: #aeb68b;
                font-family: "Consolas";
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 1px;
            }
            QLabel#subtitle {
                color: #d9d5a7;
                font-size: 15px;
            }
            QLabel#status {
                background: #3d4634;
                border-left: 4px solid #f6e58d;
                border-radius: 4px;
                color: #fff7c8;
                padding: 9px 11px;
            }
            QProgressBar {
                background: #414a38;
                border: none;
                border-radius: 2px;
            }
            QProgressBar::chunk {
                background: #f6e58d;
                border-radius: 2px;
            }
            QToolTip {
                background: #fffbea;
                border: 1px solid #c9bd6a;
                color: #30382b;
                padding: 8px;
            }
            QLabel#emptyState {
                color: #d9d5a7;
                font-size: 15px;
            }
            QLabel#findingCount {
                color: #c9bd6a;
                font-family: "Consolas";
                font-size: 11px;
                font-weight: 700;
                padding: 0 8px;
            }
            QFrame#findingCard {
                background: #fffbea;
                border: 1px solid #c9bd6a;
                border-left: 5px solid #f6e58d;
                border-radius: 4px;
            }
            QLabel#cardLabel {
                color: #667052;
                font-family: "Consolas";
                font-size: 11px;
                font-weight: 800;
                letter-spacing: 1px;
            }
            QLabel#cardValue {
                color: #252b21;
                font-size: 16px;
                font-weight: 750;
            }
            QLabel#cardMeaning {
                color: #414a38;
                font-size: 13px;
            }
            QLabel#cardDetail {
                background: #e9e2b9;
                border: none;
                color: #343b2d;
                padding: 10px;
            }
            QLabel#cardNote {
                background: #dce2c7;
                border: none;
                color: #343b2d;
                padding: 10px;
            }
            QLineEdit {
                background: #fffbea;
                border: 2px solid #c9bd6a;
                border-radius: 7px;
                color: #252b21;
                padding: 10px 12px;
                selection-background-color: #657153;
                selection-color: #fffbea;
            }
            QLineEdit:focus { border-color: #f6e58d; }
            QTabWidget::pane {
                background: #fffbea;
                border: 1px solid #657153;
                border-radius: 6px;
                top: -1px;
                padding: 2px;
            }
            QTabBar::tab { min-width: 104px; height: 42px; }
            QScrollArea, QScrollArea > QWidget > QWidget { background: #30382b; }
            QTableWidget {
                alternate-background-color: #f0e9c3;
                background: #fffbea;
                border: 1px solid #657153;
                color: #252b21;
                gridline-color: #d3ca94;
                selection-background-color: #687456;
                selection-color: #fffbea;
                font-size: 12px;
                outline: none;
            }
            QHeaderView::section {
                background: #59634c;
                border: none;
                border-right: 1px solid #7b866c;
                color: #fff7c8;
                font-weight: 700;
                padding: 10px 8px;
            }
            QScrollBar:vertical {
                background: #e7dfb6;
                width: 12px;
            }
            QScrollBar::handle:vertical {
                background: #778264;
                border-radius: 5px;
                min-height: 24px;
            }
        """)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._launch_animated:
            return
        self._launch_animated = True
        self.setWindowOpacity(0.0)
        self._launch_animation = QPropertyAnimation(self, b"windowOpacity", self)
        self._launch_animation.setDuration(320)
        self._launch_animation.setStartValue(0.0)
        self._launch_animation.setEndValue(1.0)
        self._launch_animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._launch_animation.start()

    @Slot(int)
    def animate_current_tab(self, index: int) -> None:
        widget = self.tabs.widget(index)
        if widget is None:
            return
        effect = QGraphicsOpacityEffect(widget)
        widget.setGraphicsEffect(effect)
        self._tab_animation = QPropertyAnimation(effect, b"opacity", self)
        self._tab_animation.setDuration(180)
        self._tab_animation.setStartValue(0.35)
        self._tab_animation.setEndValue(1.0)
        self._tab_animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._tab_animation.finished.connect(lambda: widget.setGraphicsEffect(None))
        self._tab_animation.start()

    @Slot()
    def start_analysis(self) -> None:
        try:
            target = validate_target(self.input.text())
        except ValidationError as exc:
            QMessageBox.warning(self, "Invalid website", str(exc))
            self.status.setText(str(exc))
            self.input.setFocus()
            return
        self.button.setEnabled(False)
        self.input.setEnabled(False)
        self.progress.show()
        for view in self.views.values():
            view.set_findings([])
        self.status.setText(f"Analyzing {target.hostname}…")
        worker = OverviewWorker(target)
        worker.signals.progress.connect(self.status.setText)
        worker.signals.finished.connect(self.show_result)
        worker.signals.failed.connect(self.show_failure)
        self.pool.start(worker)

    @Slot(object)
    def show_result(self, result: AnalysisResult) -> None:
        total_findings = 0
        for section, findings in result.sections.items():
            self.views[section].set_findings(findings)
            total_findings += len(findings)
            tab_index = list(self.views).index(section)
            self.tabs.setTabText(tab_index, f"{section}  {len(findings)}")
        if result.warnings:
            self.status.setText(f"ANALYSIS COMPLETE  /  {total_findings} findings  /  {len(result.warnings)} availability note(s): " + " ".join(result.warnings))
        else:
            self.status.setText(f"ANALYSIS COMPLETE  /  {total_findings} findings across 6 sections.")
        self.progress.hide()
        self._unlock()

    @Slot(str)
    def show_failure(self, message: str) -> None:
        self.status.setText(message)
        self.progress.hide()
        QMessageBox.warning(self, "Analysis unavailable", message)
        self._unlock()

    def _unlock(self) -> None:
        self.button.setEnabled(True)
        self.input.setEnabled(True)
