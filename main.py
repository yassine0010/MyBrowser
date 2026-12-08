import os
import socket
import sys
from pathlib import Path


def _configure_remote_debugging() -> int:
    """Ensure QtWebEngine exposes a local CDP debugging port for the network inspector."""
    raw = os.environ.get("QTWEBENGINE_REMOTE_DEBUGGING", "").strip()
    if raw:
        port_part = raw.rsplit(":", 1)[-1]
        if port_part.isdigit():
            port = int(port_part)
        else:
            port = _find_free_port()
            os.environ["QTWEBENGINE_REMOTE_DEBUGGING"] = f"127.0.0.1:{port}"
    else:
        port = _find_free_port()
        os.environ["QTWEBENGINE_REMOTE_DEBUGGING"] = f"127.0.0.1:{port}"

    flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "").strip()
    if "--remote-allow-origins=" not in flags:
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = f"{flags} --remote-allow-origins=*".strip()

    return port


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


debug_port = _configure_remote_debugging()

from PySide6.QtWidgets import QApplication
from browser.main_window import MainWindow


app = QApplication(sys.argv)

# Charger le fichier QSS
style_path = Path(__file__).parent / "browser" / "style.qss"

with open(style_path, "r", encoding="utf-8") as file:
    app.setStyleSheet(file.read())

# Lancer le navigateur
window = MainWindow(debug_port=debug_port)
window.show()

sys.exit(app.exec())