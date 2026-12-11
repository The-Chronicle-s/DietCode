"""End-to-end HTTP API integration tests for the Ghost Paper frontend contract."""

import http.client
import json
import threading
import unittest
from typing import Any, Dict, Optional, Tuple

from api import start_api_server
from auth_access import TOTPVerifier


class TestFrontendAPIContract(unittest.TestCase):
    """Tests all 5 Ghost Paper screens' live HTTP endpoints against api/server.py."""

    def setUp(self) -> None:
        self.server, self.runtime = start_api_server("127.0.0.1", 0)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()

    def _req(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        token: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": "127.0.0.1", "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        conn.close()
        return resp.status, (json.loads(raw) if raw else {})

    def _login(self, username: str, password: str, with_totp: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"username": username, "password": password}
        if with_totp:
            payload["mfa_code"] = TOTPVerifier.generate_code(self.runtime.totp_secrets[username])
        status, data = self._req("POST", "/api/v1/auth/login", payload)
        self.assertEqual(status, 200, f"Login failed for {username}: {data}")
        return data

    def test_01_auth_roles_and_logout_revocation(self) -> None:
        st_h, health = self._req("GET", "/health")
        self.assertEqual(st_h, 200)
        self.assertTrue(health["hardware_simulation"])

        # Setter cannot access GHOST COMMAND or generate papers
        setter = self._login("setter_1", "SetterPass!11")
        st_cmd, _ = self._req("GET", "/api/v1/command/overview", token=setter["access_token"])
        self.assertEqual(st_cmd, 403)
        st_gen, _ = self._req("POST", "/api/v1/vault/generate", {"paper_type": "PAPER_A", "centre_count": 5}, token=setter["access_token"])
        self.assertEqual(st_gen, 403)

        # Logout revokes session -> subsequent /me fails 401
        st_out, _ = self._req("POST", "/api/v1/auth/logout", {}, token=setter["access_token"])
        self.assertEqual(st_out, 200)
        st_me, _ = self._req("GET", "/api/v1/auth/me", token=setter["access_token"])
        self.assertEqual(st_me, 401)

    def test_02_all_five_screens_live_workflow(self) -> None:
        adm = self._login("admin_1", "AdminPass!99", with_totp=True)
        adm_tok = adm["access_token"]

        # Screen 2: PAPER VAULT (generate Paper A & Paper B, verify no plaintext, approve & lock)
        st_ga, ga = self._req("POST", "/api/v1/vault/generate", {"paper_type": "PAPER_A", "centre_count": 5}, token=adm_tok)
        self.assertEqual(st_ga, 200)
        st_gb, gb = self._req("POST", "/api/v1/vault/generate", {"paper_type": "PAPER_B", "centre_count": 5}, token=adm_tok)
        self.assertEqual(st_gb, 200)
        self.assertNotEqual(ga["sample_fingerprint"], gb["sample_fingerprint"])

        pid = ga["sample_paper_id"]
        st_v, vault = self._req("GET", "/api/v1/vault/overview", token=adm_tok)
        self.assertEqual(st_v, 200)
        self.assertFalse(vault["question_bank"]["plaintext_exposed"])
        st_lock, locked = self._req("POST", "/api/v1/vault/approve", {"paper_id": pid}, token=adm_tok)
        self.assertEqual(st_lock, 200)
        self.assertTrue(locked["approved"])

        # Screen 3: TRUSTEE CONTROL (3 distinct approvals, duplicate blocked, Shamir 2-share fail / 3-share pass)
        for idx in (1, 2, 3):
            tr = self._login(f"trustee_{idx}", f"TrusteePass!{idx}0", with_totp=True)
            st_ta, ta = self._req("POST", "/api/v1/trustees/approve", {"paper_id": pid}, token=tr["access_token"])
            self.assertEqual(st_ta, 200)
            if idx == 1:
                st_dup, _ = self._req("POST", "/api/v1/trustees/approve", {"paper_id": pid}, token=tr["access_token"])
                self.assertEqual(st_dup, 403)

        st_ts, tstat = self._req("GET", f"/api/v1/trustees/status?paper_id={pid}", token=adm_tok)
        self.assertEqual(st_ts, 200)
        self.assertTrue(tstat["quorum_met"])

        st_sh2, _ = self._req("POST", "/api/v1/trustees/threshold-demo", {"paper_id": pid, "share_indices": [1, 2]}, token=adm_tok)
        self.assertEqual(st_sh2, 400)
        st_sh3, sh3 = self._req("POST", "/api/v1/trustees/threshold-demo", {"paper_id": pid, "share_indices": [1, 2, 3]}, token=adm_tok)
        self.assertEqual(st_sh3, 200)
        self.assertTrue(sh3["reconstructed_verified"])

        # Removed website routes must return 404
        st_gz, _ = self._req("GET", f"/api/v1/ghost-zero/lifecycle?paper_id={pid}", token=adm_tok)
        self.assertEqual(st_gz, 404)
        st_f, _ = self._req("GET", "/api/v1/forensics/reports", token=adm_tok)
        self.assertEqual(st_f, 404)

        # Screen 1: COMMAND CENTER
        st_cmd, cmd_data = self._req("GET", "/api/v1/command/overview", token=adm_tok)
        self.assertEqual(st_cmd, 200)
        self.assertTrue(cmd_data["audit_verification"]["chain_valid"])
        self.assertEqual(cmd_data["paper_stats"]["generated_count"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
