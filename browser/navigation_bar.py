from PySide6.QtWidgets import (
    QWidget,
    QPushButton,
    QLineEdit,
    QHBoxLayout
)

from PySide6.QtCore import QUrl


class NavigationBar(QWidget):

    def __init__(self, browser=None):
        super().__init__()

        self.browser = None

        # 1. Create buttons
        self.back_button = QPushButton("‹")
        self.forward_button = QPushButton("›")
        self.refresh_button = QPushButton("↻")

        # 2. Create address bar
        self.url_bar = QLineEdit()
        self.url_bar.setPlaceholderText("Enter URL...")

        # 2b. Network inspector toggle button
        self.inspector_button = QPushButton("Network")
        self.inspector_button.setObjectName("InspectorToggleButton")
        self.inspector_button.setCheckable(True)

        # 3. Set tooltips
        self.back_button.setToolTip("Back")
        self.forward_button.setToolTip("Forward")
        self.refresh_button.setToolTip("Refresh")
        self.inspector_button.setToolTip("Toggle Network & Connection Inspector (F12 / Ctrl+Shift+I)")

        self.setMinimumHeight(48)

        # 4. Create layout
        layout = QHBoxLayout()

        layout.addWidget(self.back_button)
        layout.addWidget(self.forward_button)
        layout.addWidget(self.refresh_button)
        layout.addWidget(self.url_bar)
        layout.addWidget(self.inspector_button)

        self.setLayout(layout)

        # 5. Connect signals
        self.back_button.clicked.connect(self.go_back)
        self.forward_button.clicked.connect(self.go_forward)
        self.refresh_button.clicked.connect(self.reload_page)

        self.url_bar.returnPressed.connect(self.navigate)

        # 6. Set initial browser
        if browser:
            self.set_browser(browser)

    def set_browser(self, browser):
        self.browser = browser
        self.url_bar.setText(browser.url().toString())

    def go_back(self):
        if self.browser:
            self.browser.back()

    def go_forward(self):
        if self.browser:
            self.browser.forward()

    def reload_page(self):
        if self.browser:
            self.browser.reload()

    def navigate(self):
        if not self.browser:
            return

        url = self.url_bar.text().strip()

        if not url:
            return

        if "://" not in url:
            url = "https://" + url

        self.browser.setUrl(QUrl(url))

    def update_url(self, url):
        self.url_bar.setText(url.toString())