"""Phase 3 API bridge security audit and regression tests."""

import http.client
import json
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple

from api import start_api_server
from auth_access import TOTPVerifier


class TestPhase3APISecurity(unittest.TestCase):
    """Tests API bridge hardening: CORS, oversized payloads, method abuse, RBAC, and replay."""

    def setUp(self) -> None:
        self.server, self.runtime = start_api_server("127.0.0.1", 0)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()

    def _raw_req(
        self,
        method: str,
        path: str,
        raw_body: bytes = b"",
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        req_headers = {"Host": "127.0.0.1", "Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_hdrs, data

    def _login(self, username: str, password: str, with_totp: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"username": username, "password": password}
        if with_totp:
            payload["mfa_code"] = TOTPVerifier.generate_code(self.runtime.totp_secrets[username])
        st, _, raw = self._raw_req("POST", "/api/v1/auth/login", json.dumps(payload).encode("utf-8"))
        self.assertEqual(st, 200)
        return json.loads(raw)

    def test_01_cors_disallows_untrusted_origins_and_never_wildcard(self) -> None:
        st1, hdrs1, _ = self._raw_req("GET", "/health", headers={"Origin": "https://evil.attacker.test"})
        self.assertEqual(st1, 200)
        self.assertNotIn("access-control-allow-origin", hdrs1)

        st2, hdrs2, _ = self._raw_req("GET", "/health", headers={"Origin": "http://127.0.0.1:5173"})
        self.assertEqual(st2, 200)
        self.assertEqual(hdrs2.get("access-control-allow-origin"), "http://127.0.0.1:5173")

    def test_02_oversized_malformed_json_and_method_abuse_blocked(self) -> None:
        # Oversized Content-Length rejected with 413 before reading body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("POST", "/api/v1/auth/login")
        conn.putheader("Host", "127.0.0.1")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "2000000")
        conn.endheaders()
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 413)

        # Malformed JSON -> 400 without stack trace
        st_bad, _, raw_bad = self._raw_req("POST", "/api/v1/auth/login", b"{not-json")
        self.assertEqual(st_bad, 400)
        self.assertNotIn("Traceback", raw_bad)

        # HTTP TRACE method abuse -> 405
        st_tr, _, _ = self._raw_req("TRACE", "/health")
        self.assertEqual(st_tr, 405)

    def test_03_forged_mfa_header_and_auth_bypass_blocked(self) -> None:
        # Unauthenticated access to protected route -> 401
        st_unauth, _, _ = self._raw_req("GET", "/api/v1/command/overview")
        self.assertEqual(st_unauth, 401)

        # Setter sending forged X-Admin-MFA-Verified: true -> 403
        setter = self._login("setter_1", "SetterPass!11")
        st_forged, _, _ = self._raw_req(
            "GET",
            "/api/v1/command/overview",
            headers={
                "Authorization": f"Bearer {setter['access_token']}",
                "X-Admin-MFA-Verified": "true",
            },
        )
        self.assertEqual(st_forged, 403)

    def test_04_refresh_replay_and_concurrent_refresh_race(self) -> None:
        setter = self._login("setter_1", "SetterPass!11")
        rt = setter["refresh_token"]

        ok_count = 0
        fail_count = 0
        lock = threading.Lock()

        def worker() -> None:
            nonlocal ok_count, fail_count
            st, _, _ = self._raw_req("POST", "/api/v1/auth/refresh", json.dumps({"refresh_token": rt}).encode())
            with lock:
                if st == 200:
                    ok_count += 1
                else:
                    fail_count += 1

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(ok_count, 1)
        self.assertEqual(fail_count, 1)

        # Subsequent replay of same old refresh token -> 401
        st_rep, _, _ = self._raw_req("POST", "/api/v1/auth/refresh", json.dumps({"refresh_token": rt}).encode())
        self.assertEqual(st_rep, 401)

    def test_05_rate_limiting_enforced_over_http(self) -> None:
        # Trigger auth_rate_limit (50/60s in GhostPaperPlatform) -> 429
        statuses: List[int] = []
        for _ in range(52):
            st, _, _ = self._raw_req("POST", "/api/v1/auth/login", b'{"username":"x","password":"y"}')
            statuses.append(st)
        self.assertIn(429, statuses)


if __name__ == "__main__":
    unittest.main(verbosity=2)
