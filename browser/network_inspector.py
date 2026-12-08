from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDockWidget,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTextBrowser,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from browser.cdp_client import CdpNetworkMonitor
from browser.network_model import (
    NetworkTrace,
    NetworkTraceStore,
    format_connection_process_html,
    format_request_details,
    format_response_body,
    format_response_details,
)


def _monospace_font() -> QFont:
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setPointSize(11)
    return font


class NetworkInspectorDock(QDockWidget):
    """Toggleable dock/floating window displaying live HTTP/HTTPS connection traces."""

    def __init__(
        self,
        store: NetworkTraceStore,
        monitor: CdpNetworkMonitor,
        parent: QWidget | None = None,
    ):
        super().__init__("Network Inspector", parent)
        self.store = store
        self.monitor = monitor

        self._items_by_key: dict[tuple[str, str], QTreeWidgetItem] = {}
        self._selected_key: tuple[str, str] | None = None
        self._cdp_status = "Connecting..."

        self.setObjectName("NetworkInspectorDock")
        self.setAllowedAreas(
            Qt.DockWidgetArea.RightDockWidgetArea
            | Qt.DockWidgetArea.LeftDockWidgetArea
            | Qt.DockWidgetArea.BottomDockWidgetArea
        )
        self.setFeatures(
            QDockWidget.DockWidgetFeature.DockWidgetClosable
            | QDockWidget.DockWidgetFeature.DockWidgetMovable
            | QDockWidget.DockWidgetFeature.DockWidgetFloatable
        )
        self.setMinimumWidth(420)
        self.setMinimumHeight(320)

        container = QWidget(self)
        container.setObjectName("NetworkInspectorBody")
        root_layout = QVBoxLayout(container)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(6)

        # Row 1: Filters
        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)

        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter URL, method, status...")
        self.filter_input.setClearButtonEnabled(True)

        self.type_filter = QComboBox()
        self.type_filter.addItems(["All", "Document", "XHR / Fetch", "Script / CSS", "Media / Other"])

        self.session_filter = QComboBox()
        self.session_filter.addItem("All Tabs", "")

        filter_row.addWidget(self.filter_input, stretch=2)
        filter_row.addWidget(self.type_filter)
        filter_row.addWidget(self.session_filter)
        root_layout.addLayout(filter_row)

        # Row 2: Status + Actions
        action_row = QHBoxLayout()
        action_row.setSpacing(6)

        self.status_label = QLabel("Connecting... • 0 requests")
        self.status_label.setObjectName("InspectorStatusLabel")

        self.popout_button = QPushButton("Pop Out")
        self.popout_button.setToolTip("Detach into a separate floating small window (or re-dock)")

        self.clear_button = QPushButton("Clear")
        self.clear_button.setToolTip("Clear captured network requests")

        action_row.addWidget(self.status_label, stretch=1)
        action_row.addWidget(self.popout_button)
        action_row.addWidget(self.clear_button)
        root_layout.addLayout(action_row)

        # Splitter: Request table (top) + Connection/Headers/Body details (bottom)
        splitter = QSplitter(Qt.Orientation.Vertical)

        self.requests_tree = QTreeWidget()
        self.requests_tree.setObjectName("RequestsTree")
        self.requests_tree.setHeaderLabels(["Method", "Resource", "Status", "Type", "Time"])
        self.requests_tree.setRootIsDecorated(False)
        self.requests_tree.setAlternatingRowColors(False)
        self.requests_tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.requests_tree.setUniformRowHeights(True)

        header = self.requests_tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)

        self.detail_tabs = QTabWidget()
        self.detail_tabs.setObjectName("InspectorDetailTabs")

        self.connection_view = QTextBrowser()
        self.connection_view.setOpenLinks(False)
        self.connection_view.setHtml(self._empty_connection_html())

        mono = _monospace_font()

        self.request_view = QPlainTextEdit()
        self.request_view.setReadOnly(True)
        self.request_view.setFont(mono)
        self.request_view.setPlaceholderText("Select a request above to inspect its HTTP request and headers.")

        self.response_view = QPlainTextEdit()
        self.response_view.setReadOnly(True)
        self.response_view.setFont(mono)
        self.response_view.setPlaceholderText("Select a request above to inspect response status and headers.")

        self.body_view = QPlainTextEdit()
        self.body_view.setReadOnly(True)
        self.body_view.setFont(mono)
        self.body_view.setPlaceholderText("Select a completed request above to inspect its response body.")

        self.detail_tabs.addTab(self.connection_view, "Connection")
        self.detail_tabs.addTab(self.request_view, "Request")
        self.detail_tabs.addTab(self.response_view, "Response")
        self.detail_tabs.addTab(self.body_view, "Body")

        splitter.addWidget(self.requests_tree)
        splitter.addWidget(self.detail_tabs)
        splitter.setSizes([240, 360])

        root_layout.addWidget(splitter, stretch=1)
        self.setWidget(container)

        # Wire signals
        self.filter_input.textChanged.connect(self._apply_filters)
        self.type_filter.currentIndexChanged.connect(self._apply_filters)
        self.session_filter.currentIndexChanged.connect(self._apply_filters)
        self.clear_button.clicked.connect(self.clear_requests)
        self.popout_button.clicked.connect(self._toggle_floating)
        self.topLevelChanged.connect(self._on_floating_changed)
        self.requests_tree.currentItemChanged.connect(self._on_current_item_changed)
        self.detail_tabs.currentChanged.connect(self._on_detail_tab_changed)

        self.monitor.trace_added.connect(self._on_trace_added)
        self.monitor.trace_updated.connect(self._on_trace_updated)
        self.monitor.targets_changed.connect(self._refresh_sessions)
        self.monitor.status_changed.connect(self._on_status_changed)

    def clear_requests(self) -> None:
        self.store.clear()
        self._items_by_key.clear()
        self._selected_key = None
        self.requests_tree.clear()
        self.connection_view.setHtml(self._empty_connection_html())
        self.request_view.clear()
        self.response_view.clear()
        self.body_view.clear()
        self._update_status_label()

    def _toggle_floating(self) -> None:
        floating = not self.isFloating()
        self.setFloating(floating)
        if floating:
            self.resize(520, 640)

    def _on_floating_changed(self, floating: bool) -> None:
        self.popout_button.setText("Dock" if floating else "Pop Out")

    def _on_status_changed(self, status: str) -> None:
        self._cdp_status = status
        self._update_status_label()

    def _refresh_sessions(self) -> None:
        current_session = self.session_filter.currentData()
        self.session_filter.blockSignals(True)
        self.session_filter.clear()
        self.session_filter.addItem("All Tabs", "")
        for session_id, label in self.monitor.active_sessions():
            self.session_filter.addItem(label, session_id)
        idx = self.session_filter.findData(current_session)
        self.session_filter.setCurrentIndex(idx if idx != -1 else 0)
        self.session_filter.blockSignals(False)
        self._apply_filters()

    def _on_trace_added(self, trace: NetworkTrace) -> None:
        key = (trace.session_id, trace.request_id)
        item = QTreeWidgetItem()
        item.setData(0, Qt.ItemDataRole.UserRole, key)
        self._populate_item(item, trace)
        self.requests_tree.addTopLevelItem(item)
        self._items_by_key[key] = item
        item.setHidden(not self._matches_filters(trace))

        self._prune_evicted_items()
        self._update_status_label()

        if self._selected_key is None and trace.resource_type == "Document" and not item.isHidden():
            self.requests_tree.setCurrentItem(item)

    def _on_trace_updated(self, trace: NetworkTrace) -> None:
        key = (trace.session_id, trace.request_id)
        item = self._items_by_key.get(key)
        if item is not None:
            self._populate_item(item, trace)
            item.setHidden(not self._matches_filters(trace))

        if self._selected_key == key:
            self._render_trace_details(trace)
            if trace.state == "complete" and not trace.body_fetched:
                self.monitor.fetch_response_body(trace)

    def _on_current_item_changed(self, current: QTreeWidgetItem | None, _previous: QTreeWidgetItem | None) -> None:
        if current is None:
            self._selected_key = None
            return
        key = current.data(0, Qt.ItemDataRole.UserRole)
        if not key:
            return
        self._selected_key = key
        trace = self.store.get(key[0], key[1])
        if trace is None:
            return
        self._render_trace_details(trace)
        if trace.state == "complete" and not trace.body_fetched:
            self.monitor.fetch_response_body(trace)

    def _on_detail_tab_changed(self, _index: int) -> None:
        if self._selected_key is None:
            return
        trace = self.store.get(self._selected_key[0], self._selected_key[1])
        if trace and trace.state == "complete" and not trace.body_fetched:
            self.monitor.fetch_response_body(trace)

    def _render_trace_details(self, trace: NetworkTrace) -> None:
        self.connection_view.setHtml(format_connection_process_html(trace))
        self.request_view.setPlainText(format_request_details(trace))
        self.response_view.setPlainText(format_response_details(trace))
        self.body_view.setPlainText(format_response_body(trace))

    def _populate_item(self, item: QTreeWidgetItem, trace: NetworkTrace) -> None:
        duration = trace.duration_ms
        time_text = f"{duration:.0f} ms" if duration is not None else "..."
        item.setText(0, trace.method)
        item.setText(1, trace.display_name)
        item.setText(2, trace.status_display)
        item.setText(3, trace.resource_type)
        item.setText(4, time_text)
        item.setToolTip(1, trace.url)

        method_colors = {
            "GET": "#818CF8",
            "POST": "#FBBF24",
            "PUT": "#FBBF24",
            "PATCH": "#FBBF24",
            "DELETE": "#F87171",
        }
        item.setForeground(0, QColor(method_colors.get(trace.method.upper(), "#E5E7EB")))

        if trace.state == "failed":
            status_color = "#F87171"
        elif trace.status is None:
            status_color = "#93C5FD"
        elif 200 <= trace.status < 300:
            status_color = "#34D399"
        elif 300 <= trace.status < 400:
            status_color = "#FBBF24"
        else:
            status_color = "#F87171"
        item.setForeground(2, QColor(status_color))

    def _matches_filters(self, trace: NetworkTrace) -> bool:
        session_id = self.session_filter.currentData()
        if session_id and trace.session_id != session_id:
            return False

        type_group = self.type_filter.currentText()
        rtype = trace.resource_type
        if type_group == "Document" and rtype != "Document":
            return False
        if type_group == "XHR / Fetch" and rtype not in ("XHR", "Fetch"):
            return False
        if type_group == "Script / CSS" and rtype not in ("Script", "Stylesheet"):
            return False
        if type_group == "Media / Other" and rtype in ("Document", "XHR", "Fetch", "Script", "Stylesheet"):
            return False

        needle = self.filter_input.text().strip().lower()
        if needle:
            haystack = f"{trace.method} {trace.url} {trace.status_display} {trace.resource_type}".lower()
            if needle not in haystack:
                return False

        return True

    def _apply_filters(self) -> None:
        visible = 0
        for index in range(self.requests_tree.topLevelItemCount()):
            item = self.requests_tree.topLevelItem(index)
            key = item.data(0, Qt.ItemDataRole.UserRole)
            trace = self.store.get(key[0], key[1]) if key else None
            show = bool(trace and self._matches_filters(trace))
            item.setHidden(not show)
            if show:
                visible += 1
        self._update_status_label(visible=visible)

    def _prune_evicted_items(self) -> None:
        while self.requests_tree.topLevelItemCount() > len(self.store.traces):
            top = self.requests_tree.topLevelItem(0)
            if top is None:
                break
            key = top.data(0, Qt.ItemDataRole.UserRole)
            if key and self.store.get(key[0], key[1]) is not None:
                break
            self.requests_tree.takeTopLevelItem(0)
            if key:
                self._items_by_key.pop(key, None)
                if key == self._selected_key:
                    self._selected_key = None

    def _update_status_label(self, visible: int | None = None) -> None:
        total = len(self.store.traces)
        if visible is None:
            visible = sum(
                1
                for i in range(self.requests_tree.topLevelItemCount())
                if not self.requests_tree.topLevelItem(i).isHidden()
            )
        count_text = f"{total} requests" if visible == total else f"{visible}/{total} requests"
        self.status_label.setText(f"{self._cdp_status} • {count_text}")

    @staticmethod
    def _empty_connection_html() -> str:
        return """
        <html>
          <body style="background-color:#171923;color:#9CA3AF;padding:12px;">
            <p style="margin:0;font-size:12px;">
              Click a website or navigate in the browser to capture live traffic.<br><br>
              Select any request above to inspect:
              <br>• Full connection process (DNS, TCP, TLS certificate, Redirects, TTFB)
              <br>• Raw HTTP request line (<code>GET /...</code>) &amp; headers
              <br>• HTTP response status, headers &amp; body
            </p>
          </body>
        </html>
        """
