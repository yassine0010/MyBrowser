import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QMainWindow,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from browser.browser_tab import BrowserTab
from browser.cdp_client import CdpNetworkMonitor
from browser.navigation_bar import NavigationBar
from browser.network_inspector import NetworkInspectorDock
from browser.network_model import NetworkTraceStore


class MainWindow(QMainWindow):

    def __init__(self, debug_port: int | None = None):
        super().__init__()

        self.setWindowTitle("Personal Browser")
        self.resize(1360, 820)

        if debug_port is None:
            raw_port = os.environ.get("QTWEBENGINE_REMOTE_DEBUGGING", "").rsplit(":", 1)[-1]
            debug_port = int(raw_port) if raw_port.isdigit() else None

        # Tabs manager
        self.tabs = QTabWidget()

        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)

        # Navigation bar
        self.navigation_bar = NavigationBar(None)

        # New tab button
        self.new_tab_button = QPushButton("+")

        self.new_tab_button.clicked.connect(self.add_new_tab)

        self.tabs.setCornerWidget(self.new_tab_button)

        # Main layout
        container = QWidget()
        layout = QVBoxLayout()

        layout.addWidget(self.navigation_bar)
        layout.addWidget(self.tabs)

        container.setLayout(layout)
        self.setCentralWidget(container)

        # Network & connection lifecycle inspector
        self.trace_store = NetworkTraceStore()
        self.cdp_monitor = CdpNetworkMonitor(debug_port=debug_port, store=self.trace_store, parent=self)
        self.network_inspector = NetworkInspectorDock(self.trace_store, self.cdp_monitor, self)
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.network_inspector)

        inspector_action = self.network_inspector.toggleViewAction()
        self.navigation_bar.inspector_button.clicked.connect(inspector_action.trigger)
        inspector_action.toggled.connect(self.navigation_bar.inspector_button.setChecked)
        self.navigation_bar.inspector_button.setChecked(inspector_action.isChecked())

        # Update navigation bar when changing tab
        self.tabs.currentChanged.connect(self.update_navigation)

        # First tab
        self.add_new_tab()
        self.cdp_monitor.start()

        # Keyboard shortcuts
        QShortcut(
            QKeySequence("Ctrl+T"),
            self,
            activated=self.add_new_tab
        )

        QShortcut(
            QKeySequence("Ctrl+W"),
            self,
            activated=self.close_current_tab
        )

        QShortcut(
            QKeySequence("Ctrl+L"),
            self,
            activated=self.navigation_bar.url_bar.setFocus
        )

        QShortcut(
            QKeySequence("F12"),
            self,
            activated=self.toggle_network_inspector
        )

        QShortcut(
            QKeySequence("Ctrl+Shift+I"),
            self,
            activated=self.toggle_network_inspector
        )

    def add_new_tab(self):

        browser = BrowserTab()

        index = self.tabs.addTab(browser, "New Tab")

        self.tabs.setCurrentIndex(index)

        browser.titleChanged.connect(
            lambda title, b=browser:
            self.update_tab_title(b, title)
        )

        # Update URL when navigating
        browser.urlChanged.connect(
            lambda url, b=browser:
            self.update_url_if_current(b, url)
        )

        self.update_navigation()

    def close_tab(self, index):

        if self.tabs.count() == 1:
            return

        widget = self.tabs.widget(index)

        self.tabs.removeTab(index)

        widget.deleteLater()

        self.update_navigation()

    def update_tab_title(self, browser, title):

        index = self.tabs.indexOf(browser)

        if index != -1:
            self.tabs.setTabText(index, title[:20])

    def update_navigation(self):

        browser = self.tabs.currentWidget()

        if browser:
            self.navigation_bar.set_browser(browser)

    def update_url_if_current(self, browser, url):

        if browser == self.tabs.currentWidget():
            self.navigation_bar.update_url(url)
    def close_current_tab(self):
        index = self.tabs.currentIndex()
        if index != -1:
            self.close_tab(index)

    def toggle_network_inspector(self):
        self.network_inspector.toggleViewAction().trigger()

    def closeEvent(self, event):
        self.cdp_monitor.stop()
        super().closeEvent(event)