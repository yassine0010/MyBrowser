from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import html
import json
from typing import Any
from urllib.parse import urlparse


@dataclass
class RedirectHop:
    """Single HTTP redirect step before the final request/response."""

    url: str
    status: int
    status_text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    location: str = ""


@dataclass
class TimingBreakdown:
    """Millisecond breakdown of a single HTTP/HTTPS connection lifecycle."""

    blocked_ms: float | None = None
    proxy_ms: float | None = None
    dns_ms: float | None = None
    tcp_ms: float | None = None
    ssl_ms: float | None = None
    send_ms: float | None = None
    wait_ms: float | None = None
    download_ms: float | None = None
    total_ms: float | None = None

    @classmethod
    def from_cdp(
        cls,
        timing: dict[str, Any] | None,
        start_ts: float | None = None,
        end_ts: float | None = None,
    ) -> "TimingBreakdown | None":
        """Build timing breakdown from CDP Network.ResourceTiming payload."""
        if not timing:
            if start_ts is not None and end_ts is not None and end_ts >= start_ts:
                return cls(total_ms=(end_ts - start_ts) * 1000.0)
            return None

        def delta(start_key: str, end_key: str) -> float | None:
            s = timing.get(start_key, -1)
            e = timing.get(end_key, -1)
            if isinstance(s, (int, float)) and isinstance(e, (int, float)) and s >= 0 and e >= s:
                return float(e - s)
            return None

        proxy_ms = delta("proxyStart", "proxyEnd")
        dns_ms = delta("dnsStart", "dnsEnd")
        ssl_ms = delta("sslStart", "sslEnd")
        raw_connect_ms = delta("connectStart", "connectEnd")

        # In Chromium ResourceTiming, connectStart..connectEnd wraps both TCP and TLS.
        tcp_ms: float | None = raw_connect_ms
        if raw_connect_ms is not None and ssl_ms is not None:
            ssl_start = timing.get("sslStart", -1)
            connect_start = timing.get("connectStart", -1)
            if isinstance(ssl_start, (int, float)) and isinstance(connect_start, (int, float)) and ssl_start >= connect_start >= 0:
                tcp_ms = float(ssl_start - connect_start)
            else:
                tcp_ms = max(0.0, raw_connect_ms - ssl_ms)

        send_ms = delta("sendStart", "sendEnd")

        receive_headers_end = timing.get("receiveHeadersEnd", -1)
        send_end = timing.get("sendEnd", -1)
        wait_ms: float | None = None
        if (
            isinstance(receive_headers_end, (int, float))
            and isinstance(send_end, (int, float))
            and receive_headers_end >= 0
            and send_end >= 0
            and receive_headers_end >= send_end
        ):
            wait_ms = float(receive_headers_end - send_end)

        phase_starts = [
            timing.get(k, -1)
            for k in ("proxyStart", "dnsStart", "connectStart", "sendStart")
            if isinstance(timing.get(k, -1), (int, float)) and timing.get(k, -1) >= 0
        ]
        blocked_ms = float(min(phase_starts)) if phase_starts else None

        req_time = timing.get("requestTime")
        download_ms: float | None = None
        total_ms: float | None = None
        if (
            isinstance(req_time, (int, float))
            and end_ts is not None
            and isinstance(receive_headers_end, (int, float))
            and receive_headers_end >= 0
        ):
            elapsed_ms = (end_ts - req_time) * 1000.0
            if elapsed_ms >= receive_headers_end:
                download_ms = elapsed_ms - receive_headers_end
                total_ms = elapsed_ms
        elif start_ts is not None and end_ts is not None and end_ts >= start_ts:
            total_ms = (end_ts - start_ts) * 1000.0
        elif isinstance(receive_headers_end, (int, float)) and receive_headers_end >= 0:
            total_ms = float(receive_headers_end)

        return cls(
            blocked_ms=blocked_ms,
            proxy_ms=proxy_ms,
            dns_ms=dns_ms,
            tcp_ms=tcp_ms,
            ssl_ms=ssl_ms,
            send_ms=send_ms,
            wait_ms=wait_ms,
            download_ms=download_ms,
            total_ms=total_ms,
        )


@dataclass
class SecurityInfo:
    """TLS/SSL certificate and cipher details for HTTPS connections."""

    state: str = ""
    protocol: str = ""
    cipher: str = ""
    key_exchange: str = ""
    subject_name: str = ""
    issuer: str = ""
    valid_from: float | None = None
    valid_to: float | None = None
    sans: list[str] = field(default_factory=list)

    @classmethod
    def from_cdp(cls, state: str, details: dict[str, Any] | None) -> "SecurityInfo | None":
        """Build SecurityInfo from CDP response.securityState and securityDetails."""
        if not state and not details:
            return None
        details = details or {}
        return cls(
            state=state or "",
            protocol=str(details.get("protocol", "")),
            cipher=str(details.get("cipher", "")),
            key_exchange=str(details.get("keyExchange", "")),
            subject_name=str(details.get("subjectName", "")),
            issuer=str(details.get("issuer", "")),
            valid_from=details.get("validFrom"),
            valid_to=details.get("validTo"),
            sans=[str(x) for x in details.get("sanList", [])],
        )


@dataclass
class NetworkTrace:
    """Captured lifecycle of a single browser network request and its response."""

    request_id: str
    session_id: str
    method: str
    url: str
    resource_type: str = "Other"
    protocol: str = ""
    initiator_type: str = ""
    initiator_url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    extra_request_headers: dict[str, str] = field(default_factory=dict)
    post_data: str | None = None
    redirects: list[RedirectHop] = field(default_factory=list)
    status: int | None = None
    status_text: str = ""
    mime_type: str = ""
    remote_ip: str = ""
    remote_port: int | None = None
    connection_id: str = ""
    connection_reused: bool | None = None
    from_cache: bool = False
    from_service_worker: bool = False
    response_headers: dict[str, str] = field(default_factory=dict)
    extra_response_headers: dict[str, str] = field(default_factory=dict)
    raw_timing: dict[str, Any] | None = None
    timing: TimingBreakdown | None = None
    security: SecurityInfo | None = None
    encoded_data_length: int | None = None
    error_text: str = ""
    state: str = "pending"  # pending | receiving | complete | failed
    start_timestamp: float | None = None
    end_timestamp: float | None = None
    wall_time: float | None = None
    response_body: str | None = None
    response_body_base64: bool = False
    body_fetched: bool = False
    body_error: str | None = None

    @property
    def host(self) -> str:
        parsed = urlparse(self.url)
        return parsed.netloc or parsed.scheme or self.url

    @property
    def path_and_query(self) -> str:
        parsed = urlparse(self.url)
        if parsed.scheme in ("data", "blob", "about"):
            return self.url[:80] + ("..." if len(self.url) > 80 else "")
        path = parsed.path or "/"
        if parsed.query:
            return f"{path}?{parsed.query}"
        return path

    @property
    def display_name(self) -> str:
        parsed = urlparse(self.url)
        if parsed.scheme in ("data", "blob", "about"):
            return self.url[:60] + ("..." if len(self.url) > 60 else "")
        return f"{self.host}{self.path_and_query}"

    @property
    def merged_request_headers(self) -> dict[str, str]:
        merged = dict(self.request_headers)
        for key, value in self.extra_request_headers.items():
            merged[key] = value
        return merged

    @property
    def merged_response_headers(self) -> dict[str, str]:
        merged = dict(self.response_headers)
        for key, value in self.extra_response_headers.items():
            merged[key] = value
        return merged

    @property
    def status_display(self) -> str:
        if self.state == "failed":
            return "Failed"
        if self.status is None:
            return "Pending"
        if self.from_cache:
            return f"{self.status} (cache)"
        return str(self.status)

    @property
    def duration_ms(self) -> float | None:
        if self.timing and self.timing.total_ms is not None:
            return self.timing.total_ms
        if self.start_timestamp is not None and self.end_timestamp is not None:
            return max(0.0, (self.end_timestamp - self.start_timestamp) * 1000.0)
        return None


def _normalize_headers(raw_headers: dict[str, Any] | None) -> dict[str, str]:
    if not raw_headers:
        return {}
    return {str(k): str(v) for k, v in raw_headers.items()}


class NetworkTraceStore:
    """Stores and updates NetworkTrace items from CDP Network domain events."""

    def __init__(self, max_entries: int = 500):
        self.max_entries = max_entries
        self.traces: list[NetworkTrace] = []
        self._by_key: dict[tuple[str, str], NetworkTrace] = {}
        # ExtraInfo events can arrive slightly before requestWillBeSent.
        self._pending_extra_req_headers: dict[tuple[str, str], dict[str, str]] = {}
        self._pending_extra_resp_headers: dict[tuple[str, str], dict[str, str]] = {}

    def clear(self) -> None:
        self.traces.clear()
        self._by_key.clear()
        self._pending_extra_req_headers.clear()
        self._pending_extra_resp_headers.clear()

    def get(self, session_id: str, request_id: str) -> NetworkTrace | None:
        return self._by_key.get((session_id, request_id))

    def handle_cdp_event(
        self,
        session_id: str,
        method: str,
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace] | None:
        """Process a CDP Network.* event and return ('added'|'updated', trace) or None."""
        request_id = str(params.get("requestId", ""))
        if not request_id:
            return None
        key = (session_id, request_id)

        if method == "Network.requestWillBeSent":
            return self._on_request_will_be_sent(session_id, request_id, key, params)
        if method == "Network.requestWillBeSentExtraInfo":
            return self._on_request_extra_info(key, params)
        if method == "Network.responseReceived":
            return self._on_response_received(key, params)
        if method == "Network.responseReceivedExtraInfo":
            return self._on_response_extra_info(key, params)
        if method == "Network.loadingFinished":
            return self._on_loading_finished(key, params)
        if method == "Network.loadingFailed":
            return self._on_loading_failed(key, params)
        return None

    def _on_request_will_be_sent(
        self,
        session_id: str,
        request_id: str,
        key: tuple[str, str],
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace]:
        request = params.get("request", {})
        url = str(request.get("url", ""))
        method = str(request.get("method", "GET"))
        req_headers = _normalize_headers(request.get("headers"))
        post_data = request.get("postData")
        resource_type = str(params.get("type", "Other"))
        timestamp = params.get("timestamp")
        wall_time = params.get("wallTime")

        initiator = params.get("initiator", {})
        initiator_type = str(initiator.get("type", ""))
        initiator_url = str(initiator.get("url", ""))

        redirect_resp = params.get("redirectResponse")
        existing = self._by_key.get(key)

        if existing is not None and redirect_resp is not None:
            redir_headers = dict(existing.extra_response_headers)
            redir_headers.update(_normalize_headers(redirect_resp.get("headers")))
            location = redir_headers.get("location") or redir_headers.get("Location") or url
            existing.redirects.append(
                RedirectHop(
                    url=str(redirect_resp.get("url", existing.url)),
                    status=int(redirect_resp.get("status", 0)),
                    status_text=str(redirect_resp.get("statusText", "")),
                    headers=redir_headers,
                    location=location,
                )
            )
            existing.url = url
            existing.method = method
            existing.request_headers = req_headers
            existing.extra_request_headers.clear()
            existing.response_headers.clear()
            existing.extra_response_headers.clear()
            existing.post_data = post_data if post_data is not None else existing.post_data
            if resource_type:
                existing.resource_type = resource_type
            return ("updated", existing)

        extra_req = self._pending_extra_req_headers.pop(key, {})
        trace = NetworkTrace(
            request_id=request_id,
            session_id=session_id,
            method=method,
            url=url,
            resource_type=resource_type,
            initiator_type=initiator_type,
            initiator_url=initiator_url,
            request_headers=req_headers,
            extra_request_headers=extra_req,
            post_data=post_data,
            start_timestamp=timestamp,
            wall_time=wall_time,
        )
        self._append_trace(key, trace)
        return ("added", trace)

    def _on_request_extra_info(
        self,
        key: tuple[str, str],
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace] | None:
        headers = _normalize_headers(params.get("headers"))
        trace = self._by_key.get(key)
        if trace is None:
            self._pending_extra_req_headers[key] = headers
            return None
        trace.extra_request_headers = headers
        return ("updated", trace)

    def _on_response_received(
        self,
        key: tuple[str, str],
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace] | None:
        trace = self._by_key.get(key)
        if trace is None:
            return None

        response = params.get("response", {})
        trace.url = str(response.get("url", trace.url))
        trace.status = int(response.get("status", 0))
        trace.status_text = str(response.get("statusText", ""))
        trace.mime_type = str(response.get("mimeType", ""))
        trace.protocol = str(response.get("protocol", trace.protocol))
        trace.remote_ip = str(response.get("remoteIPAddress", ""))
        port = response.get("remotePort")
        trace.remote_port = int(port) if isinstance(port, int) and port > 0 else None
        conn_id = response.get("connectionId")
        trace.connection_id = str(conn_id) if conn_id is not None else ""
        if "connectionReused" in response:
            trace.connection_reused = bool(response.get("connectionReused"))
        trace.from_cache = bool(response.get("fromDiskCache") or response.get("fromPrefetchCache"))
        trace.from_service_worker = bool(response.get("fromServiceWorker"))
        trace.response_headers = _normalize_headers(response.get("headers"))

        extra_resp = self._pending_extra_resp_headers.pop(key, None)
        if extra_resp:
            trace.extra_response_headers.update(extra_resp)

        raw_timing = response.get("timing")
        if isinstance(raw_timing, dict):
            trace.raw_timing = raw_timing
        trace.timing = TimingBreakdown.from_cdp(
            trace.raw_timing,
            start_ts=trace.start_timestamp,
            end_ts=trace.end_timestamp,
        )

        security_state = str(response.get("securityState", ""))
        security_details = response.get("securityDetails")
        trace.security = SecurityInfo.from_cdp(
            security_state,
            security_details if isinstance(security_details, dict) else None,
        )

        if trace.state == "pending":
            trace.state = "receiving"

        return ("updated", trace)

    def _on_response_extra_info(
        self,
        key: tuple[str, str],
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace] | None:
        headers = _normalize_headers(params.get("headers"))
        status_code = params.get("statusCode")
        trace = self._by_key.get(key)
        if trace is None:
            self._pending_extra_resp_headers[key] = headers
            return None

        if isinstance(status_code, int) and 300 <= status_code < 400 and status_code != 304:
            for hop in reversed(trace.redirects):
                if hop.status == status_code:
                    hop.headers.update(headers)
                    return ("updated", trace)

        trace.extra_response_headers = headers
        return ("updated", trace)

    def _on_loading_finished(
        self,
        key: tuple[str, str],
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace] | None:
        trace = self._by_key.get(key)
        if trace is None:
            return None

        trace.end_timestamp = params.get("timestamp")
        encoded_len = params.get("encodedDataLength")
        if isinstance(encoded_len, (int, float)):
            trace.encoded_data_length = int(encoded_len)
        trace.timing = TimingBreakdown.from_cdp(
            trace.raw_timing,
            start_ts=trace.start_timestamp,
            end_ts=trace.end_timestamp,
        )
        trace.state = "complete"
        return ("updated", trace)

    def _on_loading_failed(
        self,
        key: tuple[str, str],
        params: dict[str, Any],
    ) -> tuple[str, NetworkTrace] | None:
        trace = self._by_key.get(key)
        if trace is None:
            return None

        trace.end_timestamp = params.get("timestamp")
        trace.error_text = str(params.get("errorText") or "Request failed")
        if params.get("canceled"):
            trace.error_text = f"{trace.error_text} (canceled)"
        trace.timing = TimingBreakdown.from_cdp(
            trace.raw_timing,
            start_ts=trace.start_timestamp,
            end_ts=trace.end_timestamp,
        )
        trace.state = "failed"
        return ("updated", trace)

    def _append_trace(self, key: tuple[str, str], trace: NetworkTrace) -> None:
        self.traces.append(trace)
        self._by_key[key] = trace
        while len(self.traces) > self.max_entries:
            oldest = self.traces.pop(0)
            self._by_key.pop((oldest.session_id, oldest.request_id), None)


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "—"
    if value < 1.0:
        return f"{value:.2f} ms"
    return f"{value:.1f} ms"


def _fmt_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "—"
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _fmt_epoch(ts: float | None) -> str:
    if ts is None:
        return "—"
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _status_badge_color(trace: NetworkTrace) -> str:
    if trace.state == "failed":
        return "#F87171"
    if trace.status is None:
        return "#93C5FD"
    if 200 <= trace.status < 300:
        return "#34D399"
    if 300 <= trace.status < 400:
        return "#FBBF24"
    return "#F87171"


def format_connection_process_html(trace: NetworkTrace) -> str:
    """Render a step-by-step HTML report of the full connection lifecycle."""
    esc = html.escape
    proto = trace.protocol.upper() if trace.protocol else "HTTP"
    status_color = _status_badge_color(trace)
    remote = (
        f"{trace.remote_ip}:{trace.remote_port}"
        if trace.remote_ip and trace.remote_port
        else (trace.remote_ip or "—")
    )
    t = trace.timing

    sections: list[str] = []

    # Summary banner
    status_line = trace.status_display
    if trace.status_text:
        status_line = f"{status_line} {trace.status_text}"
    sections.append(
        f"""
        <table width="100%" cellspacing="0" cellpadding="8"
               style="background-color:#242735;border:1px solid #383D52;margin-bottom:8px;">
          <tr>
            <td>
              <div style="font-size:13px;font-weight:600;color:#F9FAFB;">
                <span style="color:#818CF8;">{esc(trace.method)}</span>
                <span>{esc(trace.path_and_query)}</span>
                <span style="color:#9CA3AF;font-weight:400;">({esc(proto)})</span>
              </div>
              <div style="color:#9CA3AF;font-size:11px;margin-top:3px;">{esc(trace.url)}</div>
              <div style="margin-top:6px;font-size:12px;">
                Status: <b style="color:{status_color};">{esc(status_line)}</b>
                &nbsp;•&nbsp; Type: <b>{esc(trace.resource_type)}</b>
                &nbsp;•&nbsp; Remote: <b>{esc(remote)}</b>
                &nbsp;•&nbsp; Size: <b>{esc(_fmt_bytes(trace.encoded_data_length))}</b>
                &nbsp;•&nbsp; Total: <b>{esc(_fmt_ms(trace.duration_ms))}</b>
              </div>
            </td>
          </tr>
        </table>
        """
    )

    def step_card(number: int, title: str, badge: str, badge_color: str, rows: list[tuple[str, str]]) -> str:
        rows_html = "".join(
            f'<tr>'
            f'<td width="130" style="color:#9CA3AF;padding:2px 8px 2px 0;">{esc(k)}</td>'
            f'<td style="color:#E5E7EB;padding:2px 0;">{esc(v)}</td>'
            f'</tr>'
            for k, v in rows
        )
        return f"""
        <table width="100%" cellspacing="0" cellpadding="7"
               style="background-color:#1F2230;border:1px solid #303341;margin-bottom:8px;">
          <tr>
            <td width="4" style="background-color:{badge_color};padding:0;"></td>
            <td>
              <table width="100%" cellspacing="0" cellpadding="0" style="margin-bottom:4px;">
                <tr>
                  <td align="left"><b style="color:#F3F4F6;font-size:12px;">{number}. {esc(title)}</b></td>
                  <td align="right"><b style="color:{badge_color};font-size:11px;">[{esc(badge)}]</b></td>
                </tr>
              </table>
              <table width="100%" cellspacing="0" cellpadding="0" style="font-size:12px;">{rows_html}</table>
            </td>
          </tr>
        </table>
        """

    step_num = 1

    # Step 1: Request Initiation & Target
    req_rows = [
        ("Request Line", f"{trace.method} {trace.path_and_query} {proto}"),
        ("Host", trace.host),
        ("Time", _fmt_epoch(trace.wall_time)),
    ]
    if trace.initiator_type:
        init_val = trace.initiator_type
        if trace.initiator_url:
            init_val += f" ({trace.initiator_url})"
        req_rows.append(("Initiator", init_val))
    sections.append(step_card(step_num, "Request Prepared", trace.method, "#818CF8", req_rows))
    step_num += 1

    # Step 2 (optional): Redirect chain
    if trace.redirects:
        redir_rows = [
            (f"Hop #{idx} ({hop.status})", f"{hop.url}  →  {hop.location}")
            for idx, hop in enumerate(trace.redirects, start=1)
        ]
        sections.append(
            step_card(step_num, "HTTP Redirects", f"{len(trace.redirects)} hop(s)", "#FBBF24", redir_rows)
        )
        step_num += 1

    # Cache / Service Worker notice vs Live Network connection steps
    if trace.from_cache or trace.from_service_worker:
        source = "Service Worker" if trace.from_service_worker else "Browser Disk/Memory Cache"
        sections.append(
            step_card(
                step_num,
                "Cache Hit",
                source,
                "#34D399",
                [("Served From", source), ("Network Socket", "Skipped (served locally)")],
            )
        )
        step_num += 1
    else:
        # DNS Lookup
        dns_badge = _fmt_ms(t.dns_ms) if t and t.dns_ms is not None else ("Reused" if trace.connection_reused else "Pending/Skipped")
        dns_rows = [
            ("Hostname", trace.host),
            ("Resolved IP", remote),
            ("Duration", _fmt_ms(t.dns_ms) if t and t.dns_ms is not None else "Cached or reused socket"),
        ]
        sections.append(step_card(step_num, "DNS Resolution", dns_badge, "#60A5FA", dns_rows))
        step_num += 1

        # TCP Handshake
        tcp_badge = _fmt_ms(t.tcp_ms) if t and t.tcp_ms is not None else ("Reused" if trace.connection_reused else "—")
        conn_state = "Reused keep-alive connection" if trace.connection_reused else "New TCP handshake"
        if trace.state == "pending":
            conn_state = "Connecting..."
        tcp_rows = [
            ("Remote Socket", remote),
            ("Connection", f"{conn_state}" + (f" (ID #{trace.connection_id})" if trace.connection_id else "")),
            ("Duration", _fmt_ms(t.tcp_ms) if t else "—"),
        ]
        sections.append(step_card(step_num, "TCP Connection", tcp_badge, "#38BDF8", tcp_rows))
        step_num += 1

        # TLS / SSL Handshake (HTTPS)
        is_https = trace.url.lower().startswith("https://") or (trace.security is not None and bool(trace.security.protocol))
        if is_https:
            sec = trace.security
            tls_badge = _fmt_ms(t.ssl_ms) if t and t.ssl_ms is not None else ("Reused session" if trace.connection_reused else "Pending")
            tls_rows = [
                ("TLS Protocol", sec.protocol if sec and sec.protocol else "—"),
                ("Cipher Suite", sec.cipher if sec and sec.cipher else "—"),
                ("Certificate", sec.subject_name if sec and sec.subject_name else "—"),
                ("Issuer", sec.issuer if sec and sec.issuer else "—"),
                ("Duration", _fmt_ms(t.ssl_ms) if t else "—"),
            ]
            sections.append(step_card(step_num, "TLS / SSL Handshake", tls_badge, "#A78BFA", tls_rows))
            step_num += 1

    # HTTP Request Sent & TTFB
    send_badge = _fmt_ms(t.send_ms) if t and t.send_ms is not None else "—"
    send_rows = [
        ("Wire Request", f"{trace.method} {trace.path_and_query}"),
        ("Request Headers", f"{len(trace.merged_request_headers)} header(s)"),
        ("Send Time", _fmt_ms(t.send_ms) if t else "—"),
        ("Waiting (TTFB)", _fmt_ms(t.wait_ms) if t else "—"),
    ]
    if t and t.blocked_ms is not None and t.blocked_ms > 0.1:
        send_rows.insert(2, ("Queued / Stalled", _fmt_ms(t.blocked_ms)))
    sections.append(step_card(step_num, "HTTP Request Sent & Server Wait", send_badge, "#F472B6", send_rows))
    step_num += 1

    # HTTP Response & Download
    if trace.state == "failed":
        resp_rows = [
            ("Error", trace.error_text or "Connection failed"),
            ("Elapsed", _fmt_ms(trace.duration_ms)),
        ]
        sections.append(step_card(step_num, "Connection Failed", "Error", "#F87171", resp_rows))
    else:
        resp_badge = status_line if trace.status is not None else "Waiting"
        resp_rows = [
            ("Status", status_line),
            ("MIME Type", trace.mime_type or "—"),
            ("Response Headers", f"{len(trace.merged_response_headers)} header(s)"),
            ("Content Download", _fmt_ms(t.download_ms) if t else "—"),
            ("Transferred Size", _fmt_bytes(trace.encoded_data_length)),
            ("Total Time", _fmt_ms(trace.duration_ms)),
        ]
        sections.append(step_card(step_num, "HTTP Response Received", resp_badge, status_color, resp_rows))

    return f"""
    <html>
      <body style="background-color:#171923;color:#E5E7EB;margin:4px;">
        {"".join(sections)}
      </body>
    </html>
    """


def format_request_details(trace: NetworkTrace) -> str:
    """Format raw HTTP request line, headers, and optional POST body."""
    proto = trace.protocol.upper() if trace.protocol else "HTTP/1.1"
    lines = [f"{trace.method} {trace.path_and_query} {proto}"]
    headers = trace.merged_request_headers
    if "Host" not in headers and "host" not in headers and ":authority" not in headers and trace.host:
        lines.append(f"Host: {trace.host}")
    for key, val in headers.items():
        lines.append(f"{key}: {val}")

    if trace.post_data:
        lines.append("")
        lines.append("--- Request Body ---")
        lines.append(_try_pretty_json(trace.post_data))

    return "\n".join(lines)


def format_response_details(trace: NetworkTrace) -> str:
    """Format HTTP response status line and headers."""
    if trace.state == "failed":
        return f"Request failed: {trace.error_text or 'Unknown error'}\nURL: {trace.url}"
    if trace.status is None:
        return f"Waiting for response from {trace.url}..."

    proto = trace.protocol.upper() if trace.protocol else "HTTP"
    status_line = f"{proto} {trace.status} {trace.status_text}".strip()
    lines = [status_line]
    if trace.remote_ip:
        remote = f"{trace.remote_ip}:{trace.remote_port}" if trace.remote_port else trace.remote_ip
        lines.append(f"Remote Address: {remote}")
    if trace.mime_type:
        lines.append(f"MIME Type: {trace.mime_type}")
    lines.append("")

    headers = trace.merged_response_headers
    if headers:
        for key, val in headers.items():
            lines.append(f"{key}: {val}")
    else:
        lines.append("(No response headers captured)")

    return "\n".join(lines)


def format_response_body(trace: NetworkTrace, max_chars: int = 200_000) -> str:
    """Format captured response body for display."""
    if trace.state == "failed":
        return f"No response body ({trace.error_text or 'Request failed'})."
    if trace.state in ("pending", "receiving"):
        return "Response still loading..."
    if trace.body_error:
        return f"Body unavailable: {trace.body_error}"
    if not trace.body_fetched:
        return "Loading response body..."
    if trace.response_body is None or trace.response_body == "":
        return "(Empty response body)"
    if trace.response_body_base64:
        approx_bytes = (len(trace.response_body) * 3) // 4
        return (
            f"[Binary / base64-encoded content: ~{_fmt_bytes(approx_bytes)}]\n"
            f"MIME type: {trace.mime_type or 'unknown'}"
        )

    content = _try_pretty_json(trace.response_body)
    if len(content) > max_chars:
        return content[:max_chars] + f"\n\n... [truncated after {max_chars:,} characters]"
    return content


def _try_pretty_json(raw: str) -> str:
    stripped = raw.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            return json.dumps(parsed, indent=2, ensure_ascii=False)
        except (ValueError, TypeError):
            pass
    return raw
