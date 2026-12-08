from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import QObject, QTimer, QUrl, Signal
from PySide6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
from PySide6.QtWebSockets import QWebSocket

from browser.network_model import NetworkTrace, NetworkTraceStore


class CdpNetworkMonitor(QObject):
    """Connects to QtWebEngine's CDP remote debugging endpoint via QWebSocket."""

    trace_added = Signal(object)
    trace_updated = Signal(object)
    targets_changed = Signal()
    status_changed = Signal(str)

    def __init__(
        self,
        debug_port: int | None,
        store: NetworkTraceStore,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self.debug_port = debug_port
        self.store = store

        self._nam = QNetworkAccessManager(self)
        self._nam.finished.connect(self._on_http_finished)

        self._ws = QWebSocket()
        self._ws.connected.connect(self._on_ws_connected)
        self._ws.disconnected.connect(self._on_ws_disconnected)
        self._ws.textMessageReceived.connect(self._on_ws_message)
        if hasattr(self._ws, "errorOccurred"):
            self._ws.errorOccurred.connect(self._on_ws_error)

        self._discovery_timer = QTimer(self)
        self._discovery_timer.setInterval(250)
        self._discovery_timer.timeout.connect(self._poll_version)

        self._connected = False
        self._discovery_in_flight = False
        self._next_cmd_id = 1
        self._pending_commands: dict[int, tuple[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._attached_targets: set[str] = set()
        self._pending_attaches: set[str] = set()
        self._body_in_flight: set[tuple[str, str]] = set()

        # Fallback page-level sockets if browser-level WS isn't exposed.
        self._page_sockets: dict[str, QWebSocket] = {}

    def start(self) -> None:
        """Begin discovering and attaching to QtWebEngine's CDP endpoint."""
        if not self.debug_port:
            self.status_changed.emit("Debug port disabled")
            return
        self.status_changed.emit("Connecting...")
        self._poll_version()
        self._discovery_timer.start()

    def stop(self) -> None:
        self._discovery_timer.stop()
        self._ws.close()
        for ws in list(self._page_sockets.values()):
            ws.close()
        self._page_sockets.clear()

    def active_sessions(self) -> list[tuple[str, str]]:
        """Return [(session_id, label)] for currently attached page sessions."""
        items: list[tuple[str, str]] = []
        for session_id, info in self._sessions.items():
            if info.get("type") != "page":
                continue
            title = str(info.get("title") or "").strip()
            url = str(info.get("url") or "").strip()
            label = title or url or session_id
            if len(label) > 36:
                label = label[:33] + "..."
            items.append((session_id, label))
        return items

    def fetch_response_body(self, trace: NetworkTrace) -> None:
        """Request response body lazily via Network.getResponseBody."""
        if trace.body_fetched or trace.state in ("pending", "receiving", "failed"):
            return
        key = (trace.session_id, trace.request_id)
        if key in self._body_in_flight:
            return

        socket = self._page_sockets.get(trace.session_id) or (self._ws if self._connected else None)
        if socket is None:
            return

        self._body_in_flight.add(key)
        cmd_id = self._send_command(
            socket,
            "Network.getResponseBody",
            {"requestId": trace.request_id},
            session_id=trace.session_id if socket is self._ws else None,
        )
        self._pending_commands[cmd_id] = ("getResponseBody", key)

    def _poll_version(self) -> None:
        if not self.debug_port or self._connected or self._discovery_in_flight:
            return
        self._discovery_in_flight = True
        url = QUrl(f"http://127.0.0.1:{self.debug_port}/json/version")
        req = QNetworkRequest(url)
        reply = self._nam.get(req)
        reply.setProperty("endpoint", "version")

    def _poll_targets_list(self) -> None:
        if not self.debug_port:
            return
        url = QUrl(f"http://127.0.0.1:{self.debug_port}/json/list")
        reply = self._nam.get(QNetworkRequest(url))
        reply.setProperty("endpoint", "list")

    def _on_http_finished(self, reply: QNetworkReply) -> None:
        endpoint = reply.property("endpoint")
        if endpoint == "version":
            self._discovery_in_flight = False

        if reply.error() != QNetworkReply.NetworkError.NoError:
            reply.deleteLater()
            return

        raw = reply.readAll().data().decode("utf-8", errors="replace")
        reply.deleteLater()

        try:
            payload = json.loads(raw)
        except ValueError:
            return

        if endpoint == "version" and isinstance(payload, dict):
            ws_url = payload.get("webSocketDebuggerUrl")
            if ws_url and not self._connected:
                self._discovery_timer.stop()
                self._ws.open(QUrl(ws_url))
            elif not ws_url:
                self._poll_targets_list()
        elif endpoint == "list" and isinstance(payload, list):
            self._connect_page_sockets(payload)

    def _connect_page_sockets(self, targets: list[dict[str, Any]]) -> None:
        for target in targets:
            if target.get("type") != "page":
                continue
            target_id = str(target.get("id", ""))
            ws_url = target.get("webSocketDebuggerUrl")
            if not target_id or not ws_url or target_id in self._page_sockets:
                continue

            ws = QWebSocket(parent=self)
            self._page_sockets[target_id] = ws
            self._sessions[target_id] = target

            ws.connected.connect(lambda sid=target_id, sock=ws: self._on_page_ws_connected(sid, sock))
            ws.textMessageReceived.connect(lambda msg, sid=target_id: self._handle_cdp_payload(msg, default_session=sid))
            ws.disconnected.connect(lambda sid=target_id: self._on_page_ws_disconnected(sid))
            ws.open(QUrl(ws_url))

    def _on_page_ws_connected(self, session_id: str, sock: QWebSocket) -> None:
        self._discovery_timer.stop()
        self.status_changed.emit("Live • Page CDP")
        self._send_command(sock, "Network.enable", {})
        self.targets_changed.emit()

    def _on_page_ws_disconnected(self, session_id: str) -> None:
        ws = self._page_sockets.pop(session_id, None)
        if ws is not None:
            ws.deleteLater()
        self._sessions.pop(session_id, None)
        self.targets_changed.emit()

    def _on_ws_connected(self) -> None:
        self._connected = True
        self._discovery_timer.stop()
        self.status_changed.emit("Live • CDP")

        self._send_command(self._ws, "Target.setDiscoverTargets", {"discover": True})
        cmd_id = self._send_command(self._ws, "Target.getTargets", {})
        self._pending_commands[cmd_id] = ("getTargets", None)

    def _on_ws_disconnected(self) -> None:
        was_connected = self._connected
        self._connected = False
        self._sessions.clear()
        self._attached_targets.clear()
        self._pending_attaches.clear()
        self._body_in_flight.clear()
        if was_connected:
            self.status_changed.emit("Disconnected")
            self.targets_changed.emit()
            if self.debug_port:
                self._discovery_timer.start()

    def _on_ws_error(self, _error: Any) -> None:
        if not self._connected and self.debug_port:
            self.status_changed.emit("Waiting for engine...")
            if not self._discovery_timer.isActive():
                self._discovery_timer.start()

    def _on_ws_message(self, message: str) -> None:
        self._handle_cdp_payload(message, default_session="")

    def _handle_cdp_payload(self, message: str, default_session: str) -> None:
        try:
            data = json.loads(message)
        except ValueError:
            return

        if "id" in data:
            self._handle_command_reply(data)
            return

        method = str(data.get("method", ""))
        params = data.get("params", {})
        session_id = str(data.get("sessionId") or default_session)

        if method == "Target.attachedToTarget":
            self._on_target_attached(params)
        elif method == "Target.detachedFromTarget":
            self._on_target_detached(params)
        elif method == "Target.targetCreated":
            self._on_target_created(params)
        elif method == "Target.targetInfoChanged":
            self._on_target_info_changed(params)
        elif method == "Target.targetDestroyed":
            target_id = str(params.get("targetId", ""))
            self._attached_targets.discard(target_id)
            self._pending_attaches.discard(target_id)
        elif method.startswith("Network."):
            result = self.store.handle_cdp_event(session_id, method, params)
            if result is not None:
                kind, trace = result
                if kind == "added":
                    self.trace_added.emit(trace)
                else:
                    self.trace_updated.emit(trace)

    def _handle_command_reply(self, data: dict[str, Any]) -> None:
        cmd_id = data.get("id")
        meta = self._pending_commands.pop(cmd_id, None)
        if not meta:
            return

        action, context = meta
        if action == "getTargets":
            targets = data.get("result", {}).get("targetInfos", [])
            for info in targets:
                self._maybe_attach_target(info)
        elif action == "attachToTarget":
            target_id = str(context)
            self._pending_attaches.discard(target_id)
            if "error" in data:
                return
            session_id = data.get("result", {}).get("sessionId")
            if session_id and session_id not in self._sessions and target_id not in self._attached_targets:
                self._attached_targets.add(target_id)
                self._sessions[session_id] = {"targetId": target_id, "type": "page"}
                self._send_command(self._ws, "Network.enable", {}, session_id=session_id)
                self.targets_changed.emit()
        elif action == "getResponseBody":
            session_id, request_id = context
            self._body_in_flight.discard((session_id, request_id))
            trace = self.store.get(session_id, request_id)
            if trace is None:
                return
            if "error" in data:
                trace.body_error = str(data["error"].get("message", "Response body unavailable"))
                trace.body_fetched = True
            else:
                result = data.get("result", {})
                trace.response_body = result.get("body", "")
                trace.response_body_base64 = bool(result.get("base64Encoded", False))
                trace.body_fetched = True
            self.trace_updated.emit(trace)

    def _on_target_attached(self, params: dict[str, Any]) -> None:
        session_id = str(params.get("sessionId", ""))
        target_info = params.get("targetInfo", {})
        target_id = str(target_info.get("targetId", ""))
        target_type = str(target_info.get("type", ""))
        if not session_id:
            return

        already_enabled = session_id in self._sessions
        if target_id:
            self._attached_targets.add(target_id)
            self._pending_attaches.discard(target_id)
        self._sessions[session_id] = dict(target_info)

        if not already_enabled and target_type in ("page", "iframe", "webview"):
            self._send_command(self._ws, "Network.enable", {}, session_id=session_id)

        if params.get("waitingForDebugger"):
            self._send_command(self._ws, "Runtime.runIfWaitingForDebugger", {}, session_id=session_id)

        if target_type == "page":
            self.targets_changed.emit()

    def _on_target_detached(self, params: dict[str, Any]) -> None:
        session_id = str(params.get("sessionId", ""))
        target_id = str(params.get("targetId", ""))
        removed = self._sessions.pop(session_id, None)
        if target_id:
            self._attached_targets.discard(target_id)
        if removed and removed.get("type") == "page":
            self.targets_changed.emit()

    def _on_target_created(self, params: dict[str, Any]) -> None:
        info = params.get("targetInfo", {})
        self._maybe_attach_target(info)

    def _on_target_info_changed(self, params: dict[str, Any]) -> None:
        info = params.get("targetInfo", {})
        target_id = str(info.get("targetId", ""))
        if not target_id:
            return
        updated_page = False
        for session_id, existing in self._sessions.items():
            if existing.get("targetId") == target_id:
                self._sessions[session_id] = dict(info)
                if info.get("type") == "page":
                    updated_page = True
        if updated_page:
            self.targets_changed.emit()

    def _maybe_attach_target(self, info: dict[str, Any]) -> None:
        target_type = info.get("type")
        target_id = str(info.get("targetId", ""))
        if target_type not in ("page", "iframe", "webview") or not target_id:
            return
        if target_id in self._attached_targets or target_id in self._pending_attaches:
            return
        self._pending_attaches.add(target_id)
        cmd_id = self._send_command(
            self._ws,
            "Target.attachToTarget",
            {"targetId": target_id, "flatten": True},
        )
        self._pending_commands[cmd_id] = ("attachToTarget", target_id)

    def _send_command(
        self,
        socket: QWebSocket,
        method: str,
        params: dict[str, Any],
        session_id: str | None = None,
    ) -> int:
        cmd_id = self._next_cmd_id
        self._next_cmd_id += 1
        payload: dict[str, Any] = {
            "id": cmd_id,
            "method": method,
            "params": params,
        }
        if session_id:
            payload["sessionId"] = session_id
        socket.sendTextMessage(json.dumps(payload))
        return cmd_id
