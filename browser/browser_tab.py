from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtCore import QUrl


class BrowserTab(QWebEngineView):

    def __init__(self, parent=None):
        super().__init__(parent)

        # Page d'accueil
        self.setUrl(QUrl("https://www.google.com"))je