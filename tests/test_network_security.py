"""Local attack-simulation and security verification suite for Ghost Paper Module 1."""

import asyncio
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

from network_security import (
    GhostPaperSecurityMiddleware,
    RateLimitRule,
    SecurityConfig,
    SecurityGateway,
)


def _make_handler(gateway: SecurityGateway):
    class GatewayHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _handle_all(self) -> None:
            parsed = urlsplit(self.path)
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""
            headers = {k: v for k, v in self.headers.items()}

            decision = gateway.evaluate_request(
                peer_ip=self.client_address[0],
                method=self.command,
                path=parsed.path,
                query_string=parsed.query,
                headers=headers,
                body=body,
            )

            self.send_response(decision.status_code)
            for k, v in decision.headers.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/json")
            self.end_headers()

            if not decision.allowed:
                self.wfile.write(json.dumps(decision.error_body).encode("utf-8"))
                return

            if parsed.path == "/api/v1/auth/login":
                gateway.record_auth_outcome(self.client_address[0], success=False, subject="login")
                self.wfile.write(json.dumps({"error": "Invalid credentials"}).encode("utf-8"))
                return

            self.wfile.write(json.dumps({"status": "ok", "path": parsed.path}).encode("utf-8"))

        def do_GET(self) -> None:
            self._handle_all()

        def do_POST(self) -> None:
            self._handle_all()

        def do_TRACE(self) -> None:
            self._handle_all()

    return GatewayHTTPHandler


class TestGhostPaperNetworkSecurity(unittest.TestCase):
    """Tests all 7 required attack vectors plus TLS 1.3, ASGI, and log redaction."""

    def setUp(self) -> None:
        self.config = SecurityConfig(
            default_rate_limit=RateLimitRule(max_requests=5, window_seconds=60),
            auth_rate_limit=RateLimitRule(max_requests=20, window_seconds=60),
            brute_force_max_failures=3,
            brute_force_window_seconds=300,
            brute_force_lockout_seconds=600,
        )
        self.gateway = SecurityGateway(config=self.config)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.gateway))
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _request(
        self,
        method: str,
        path: str,
        headers: Dict[str, str] | None = None,
        body: bytes = b"",
    ) -> Tuple[int, Dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = {"Host": "127.0.0.1", "User-Agent": "GhostPaperTestClient/1.0"}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_headers, data

    def test_1_unauthorised_api_requests_blocked(self) -> None:
        status, _, _ = self._request("GET", "/api/v1/questions/1")
        self.assertEqual(status, 401)

        status_admin, _, _ = self._request(
            "GET",
            "/api/v1/admin/users",
            headers={"Authorization": "Bearer valid_format_token_12345"},
        )
        self.assertEqual(status_admin, 401)
        self.assertTrue(any(e["event_type"] == "unauthorised_api_request" for e in self.gateway.logger.events))
        self.assertTrue(any(e["event_type"] == "unauthorised_admin_access" for e in self.gateway.logger.events))

    def test_2_excessive_api_requests_rate_limited(self) -> None:
        statuses: List[int] = []
        for _ in range(7):
            status, headers, _ = self._request("GET", "/health")
            statuses.append(status)
        self.assertEqual(statuses[:5], [200, 200, 200, 200, 200])
        self.assertEqual(statuses[5:], [429, 429])
        self.assertIn("retry-after", headers)
        self.assertTrue(any(e["event_type"] == "rate_limit_exceeded" for e in self.gateway.logger.events))

    def test_3_brute_force_login_locked_out(self) -> None:
        for _ in range(3):
            status, _, _ = self._request("POST", "/api/v1/auth/login", body=b'{"user":"setter1"}')
            self.assertEqual(status, 200)
        # 4th attempt should be blocked by brute-force lockout
        status_locked, headers, _ = self._request("POST", "/api/v1/auth/login", body=b'{"user":"setter1"}')
        self.assertEqual(status_locked, 429)
        self.assertIn("retry-after", headers)
        self.assertTrue(any(e["event_type"] == "brute_force_lockout" for e in self.gateway.logger.events))

    def test_4_suspicious_http_requests_blocked(self) -> None:
        # Scanner User-Agent
        s1, _, _ = self._request("GET", "/health", headers={"User-Agent": "sqlmap/1.7"})
        self.assertEqual(s1, 403)
        # Disallowed method
        s2, _, _ = self._request("TRACE", "/health")
        self.assertEqual(s2, 405)
        # Path traversal
        s3, _, _ = self._request("GET", "/api/v1/papers/../../etc/passwd")
        self.assertEqual(s3, 403)

    def test_5_sql_injection_attempts_blocked(self) -> None:
        s1, _, _ = self._request("GET", "/api/v1/centres?id=1%20OR%201=1--")
        self.assertEqual(s1, 403)
        s2, _, _ = self._request(
            "POST",
            "/api/v1/centres/offline-sync",
            headers={"Authorization": "Bearer centre_token_1234567890"},
            body=b'{"query": "UNION SELECT question_text FROM questions"}',
        )
        self.assertEqual(s2, 403)
        self.assertTrue(any(e["event_type"] == "waf_sql_injection" for e in self.gateway.logger.events))

    def test_6_unauthorised_database_connection_refused_and_isolated(self) -> None:
        # Verify local DB/Redis ports are not publicly exposed on localhost
        for port in (5432, 6379):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                result = sock.connect_ex(("127.0.0.1", port))
                self.assertNotEqual(result, 0, f"Port {port} should not be publicly reachable")

        # Verify docker-compose segmentation isolates data_net and kms_net
        compose_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "infra",
            "docker",
            "docker-compose.network.yml",
        )
        with open(compose_path, "r", encoding="utf-8") as fh:
            compose_text = fh.read()
        self.assertIn("data_net:\n    driver: bridge\n    internal: true", compose_text)
        self.assertIn("kms_net:\n    driver: bridge\n    internal: true", compose_text)

    def test_7_internal_service_access_from_public_blocked(self) -> None:
        for path in ("/internal/keys", "/kms/decrypt", "/.env", "/postgres/query"):
            status, _, _ = self._request("GET", path)
            self.assertEqual(status, 403, f"Internal path {path} must be blocked")

        ssrf_status, _, _ = self._request(
            "GET",
            "/api/v1/centres/offline-sync?callback=http://169.254.169.254/latest/meta-data/",
            headers={"Authorization": "Bearer centre_token_1234567890"},
        )
        self.assertEqual(ssrf_status, 403)

    def test_offline_centre_sync_allowed_and_logs_redacted(self) -> None:
        status, headers, _ = self._request(
            "GET",
            "/api/v1/centres/offline-sync",
            headers={"Authorization": "Bearer centre_secret_token_99999"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-frame-options"), "DENY")

        # Trigger a logged event containing sensitive keywords and confirm redaction
        self.gateway.logger.log_event(
            event_type="test_redaction",
            severity="INFO",
            action="MONITOR",
            client_ip="127.0.0.1",
            method="POST",
            path="/api/v1/auth/login",
            reason="Authorization: Bearer super_secret_jwt_value",
            details={"question_text": "Confidential Q1", "encryption_key": "raw-aes-key"},
        )
        serialized = json.dumps(self.gateway.logger.events[-1])
        self.assertNotIn("super_secret_jwt_value", serialized)
        self.assertNotIn("Confidential Q1", serialized)
        self.assertNotIn("raw-aes-key", serialized)

    def test_asgi_middleware_integration(self) -> None:
        async def dummy_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"ok":true}'})

        middleware = GhostPaperSecurityMiddleware(dummy_app, config=self.config)
        sent_messages: List[Dict[str, Any]] = []

        async def run_asgi() -> None:
            scope = {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/questions/1",
                "query_string": b"",
                "headers": [(b"host", b"localhost")],
                "client": ("127.0.0.1", 55555),
            }

            async def receive() -> Dict[str, Any]:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg: Dict[str, Any]) -> None:
                sent_messages.append(msg)

            await middleware(scope, receive, send)

        asyncio.run(run_asgi())
        self.assertEqual(sent_messages[0]["status"], 401)

    def test_tls_1_3_local_handshake(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_file = os.path.join(tmpdir, "cert.pem")
            key_file = os.path.join(tmpdir, "key.pem")
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    key_file,
                    "-out",
                    cert_file,
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            server_ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

            srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.gateway))
            srv.socket = server_ctx.wrap_socket(srv.socket, server_side=True)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                client_ctx.load_verify_locations(cert_file)
                conn = http.client.HTTPSConnection("127.0.0.1", srv.server_port, context=client_ctx, timeout=5)
                conn.connect()
                tls_version = conn.sock.version()
                conn.request("GET", "/health", headers={"Host": "127.0.0.1"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(tls_version, "TLSv1.3")
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
