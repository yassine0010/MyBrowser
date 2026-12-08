import unittest

from browser.network_model import (
    NetworkTraceStore,
    TimingBreakdown,
    format_connection_process_html,
    format_request_details,
    format_response_body,
    format_response_details,
)


class NetworkModelTests(unittest.TestCase):
    def test_full_https_lifecycle_and_formatting(self):
        store = NetworkTraceStore()
        session = "sess-1"
        req_id = "req-1"

        res = store.handle_cdp_event(
            session,
            "Network.requestWillBeSent",
            {
                "requestId": req_id,
                "type": "Document",
                "timestamp": 100.0,
                "wallTime": 1700000000.0,
                "initiator": {"type": "other"},
                "request": {
                    "url": "https://httpbin.org/get?hello=world",
                    "method": "GET",
                    "headers": {"User-Agent": "MyBrowser/1.0"},
                },
            },
        )
        self.assertIsNotNone(res)
        kind, trace = res
        self.assertEqual(kind, "added")

        store.handle_cdp_event(
            session,
            "Network.requestWillBeSentExtraInfo",
            {
                "requestId": req_id,
                "headers": {":authority": "httpbin.org", "Accept": "text/html"},
            },
        )

        store.handle_cdp_event(
            session,
            "Network.responseReceived",
            {
                "requestId": req_id,
                "response": {
                    "url": "https://httpbin.org/get?hello=world",
                    "status": 200,
                    "statusText": "OK",
                    "mimeType": "application/json",
                    "protocol": "h2",
                    "remoteIPAddress": "54.1.2.3",
                    "remotePort": 443,
                    "connectionId": 7,
                    "connectionReused": False,
                    "headers": {"content-type": "application/json"},
                    "timing": {
                        "requestTime": 100.0,
                        "proxyStart": -1,
                        "proxyEnd": -1,
                        "dnsStart": 1.0,
                        "dnsEnd": 6.0,
                        "connectStart": 6.0,
                        "connectEnd": 46.0,
                        "sslStart": 20.0,
                        "sslEnd": 45.0,
                        "sendStart": 46.5,
                        "sendEnd": 47.0,
                        "receiveHeadersEnd": 117.0,
                    },
                    "securityState": "secure",
                    "securityDetails": {
                        "protocol": "TLS 1.3",
                        "cipher": "TLS_AES_256_GCM_SHA384",
                        "subjectName": "httpbin.org",
                        "issuer": "Amazon RSA 2048 M02",
                    },
                },
            },
        )

        store.handle_cdp_event(
            session,
            "Network.responseReceivedExtraInfo",
            {
                "requestId": req_id,
                "headers": {"x-trace": "abc"},
            },
        )

        store.handle_cdp_event(
            session,
            "Network.loadingFinished",
            {
                "requestId": req_id,
                "timestamp": 100.130,
                "encodedDataLength": 412,
            },
        )

        self.assertEqual(trace.state, "complete")
        self.assertEqual(trace.status, 200)
        self.assertEqual(trace.path_and_query, "/get?hello=world")
        self.assertEqual(trace.merged_request_headers[":authority"], "httpbin.org")
        self.assertEqual(trace.merged_response_headers["x-trace"], "abc")

        self.assertIsNotNone(trace.timing)
        self.assertAlmostEqual(trace.timing.dns_ms, 5.0)
        self.assertAlmostEqual(trace.timing.tcp_ms, 14.0)
        self.assertAlmostEqual(trace.timing.ssl_ms, 25.0)
        self.assertAlmostEqual(trace.timing.send_ms, 0.5)
        self.assertAlmostEqual(trace.timing.wait_ms, 70.0)
        self.assertAlmostEqual(trace.timing.download_ms, 13.0)
        self.assertAlmostEqual(trace.timing.total_ms, 130.0)

        self.assertIsNotNone(trace.security)
        self.assertEqual(trace.security.protocol, "TLS 1.3")
        self.assertEqual(trace.security.subject_name, "httpbin.org")

        html_report = format_connection_process_html(trace)
        self.assertIn("DNS Resolution", html_report)
        self.assertIn("TCP Connection", html_report)
        self.assertIn("TLS / SSL Handshake", html_report)
        self.assertIn("54.1.2.3:443", html_report)
        self.assertIn("TLS 1.3", html_report)

        req_text = format_request_details(trace)
        self.assertIn("GET /get?hello=world H2", req_text)
        self.assertIn("User-Agent: MyBrowser/1.0", req_text)

        resp_text = format_response_details(trace)
        self.assertIn("H2 200 OK", resp_text)
        self.assertIn("content-type: application/json", resp_text)

        trace.body_fetched = True
        trace.response_body = '{"ok":true}'
        body_text = format_response_body(trace)
        self.assertIn('"ok": true', body_text)

    def test_redirect_chain_and_out_of_order_extra_info(self):
        store = NetworkTraceStore()
        session = "sess-2"
        req_id = "req-redir"

        # ExtraInfo arriving before requestWillBeSent
        self.assertIsNone(
            store.handle_cdp_event(
                session,
                "Network.requestWillBeSentExtraInfo",
                {"requestId": req_id, "headers": {"Cookie": "a=1"}},
            )
        )

        _, first_hop = store.handle_cdp_event(
            session,
            "Network.requestWillBeSent",
            {
                "requestId": req_id,
                "type": "Document",
                "request": {"url": "http://example.com/", "method": "GET", "headers": {}},
            },
        )
        self.assertEqual(first_hop.merged_request_headers["Cookie"], "a=1")

        store.handle_cdp_event(
            session,
            "Network.responseReceivedExtraInfo",
            {"requestId": req_id, "headers": {"Location": "https://example.com/"}},
        )

        kind, trace = store.handle_cdp_event(
            session,
            "Network.requestWillBeSent",
            {
                "requestId": req_id,
                "type": "Document",
                "request": {"url": "https://example.com/", "method": "GET", "headers": {}},
                "redirectResponse": {
                    "url": "http://example.com/",
                    "status": 301,
                    "statusText": "Moved Permanently",
                    "headers": {"Location": "https://example.com/"},
                },
            },
        )

        # Chromium also emits responseReceivedExtraInfo(301) AFTER redirectResponse
        store.handle_cdp_event(
            session,
            "Network.responseReceivedExtraInfo",
            {"requestId": req_id, "statusCode": 301, "headers": {"Location": "https://example.com/", "Server": "nginx"}},
        )

        store.handle_cdp_event(
            session,
            "Network.responseReceived",
            {
                "requestId": req_id,
                "response": {
                    "url": "https://example.com/",
                    "status": 200,
                    "statusText": "OK",
                    "headers": {"Content-Type": "text/html"},
                },
            },
        )

        self.assertEqual(kind, "updated")
        self.assertEqual(len(store.traces), 1)
        self.assertEqual(len(trace.redirects), 1)
        self.assertEqual(trace.redirects[0].status, 301)
        self.assertEqual(trace.redirects[0].headers["Location"], "https://example.com/")
        self.assertEqual(trace.redirects[0].headers["Server"], "nginx")
        self.assertEqual(trace.url, "https://example.com/")
        self.assertNotIn("Location", trace.merged_response_headers)
        self.assertIn("HTTP Redirects", format_connection_process_html(trace))

    def test_failed_request_and_eviction(self):
        store = NetworkTraceStore(max_entries=2)
        for idx in range(3):
            store.handle_cdp_event(
                "s",
                "Network.requestWillBeSent",
                {
                    "requestId": f"r-{idx}",
                    "type": "XHR",
                    "timestamp": float(idx),
                    "request": {"url": f"https://example.com/{idx}", "method": "POST", "headers": {}},
                },
            )

        self.assertEqual(len(store.traces), 2)
        self.assertIsNone(store.get("s", "r-0"))

        store.handle_cdp_event(
            "s",
            "Network.loadingFailed",
            {
                "requestId": "r-2",
                "timestamp": 2.05,
                "errorText": "net::ERR_NAME_NOT_RESOLVED",
                "canceled": False,
            },
        )
        failed = store.get("s", "r-2")
        self.assertEqual(failed.state, "failed")
        self.assertEqual(failed.status_display, "Failed")
        self.assertIn("ERR_NAME_NOT_RESOLVED", format_connection_process_html(failed))
        self.assertIn("ERR_NAME_NOT_RESOLVED", format_response_details(failed))

    def test_timing_without_resource_timing(self):
        t = TimingBreakdown.from_cdp(None, start_ts=10.0, end_ts=10.25)
        self.assertIsNotNone(t)
        self.assertAlmostEqual(t.total_ms, 250.0)


if __name__ == "__main__":
    unittest.main()
