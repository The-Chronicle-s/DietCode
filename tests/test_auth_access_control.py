"""Automated security tests for Ghost Paper Module 2 & Module 1 integration."""

import asyncio
import json
import time
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from auth_access import (
    AuthService,
    AuthStateStore,
    AuthenticationError,
    AuthorizationError,
    CentreCredentialBinding,
    PaperReleaseState,
    Role,
    TOTPVerifier,
    TokenService,
)
from network_security import GhostPaperSecurityMiddleware, RateLimitRule, SecurityConfig, SecurityGateway


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestAuthAndAccessControl(unittest.TestCase):
    """Covers all 11 required Module 2 security tests and Module 1 integration."""

    def setUp(self) -> None:
        self.sec_config = SecurityConfig(
            default_rate_limit=RateLimitRule(max_requests=100, window_seconds=60),
            auth_rate_limit=RateLimitRule(max_requests=50, window_seconds=60),
            brute_force_max_failures=4,
            brute_force_window_seconds=300,
            brute_force_lockout_seconds=600,
        )
        self.gateway = SecurityGateway(config=self.sec_config)
        self.store = AuthStateStore()
        self.token_svc = TokenService(SYNTHETIC_SIGNING_KEY)
        self.auth = AuthService(
            gateway=self.gateway,
            store=self.store,
            token_service=self.token_svc,
            access_ttl_seconds=300,
            refresh_ttl_seconds=1800,
        )

        # Synthetic test accounts
        self.setter_a = self.auth.register_user("u-set-a", "setter_a", "StrongPass!A1", Role.SETTER)
        self.setter_b = self.auth.register_user("u-set-b", "setter_b", "StrongPass!B2", Role.SETTER)

        self.admin_secret = TOTPVerifier.generate_secret()
        self.admin = self.auth.register_user(
            "u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.admin_secret
        )

        self.auditor = self.auth.register_user("u-aud-1", "auditor_1", "AuditPass!77", Role.AUDITOR)

        self.trustee_secrets: Dict[str, str] = {}
        for idx in range(1, 6):
            sec = TOTPVerifier.generate_secret()
            uid = f"u-tr-{idx}"
            self.trustee_secrets[uid] = sec
            self.auth.register_user(uid, f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)

        self.centre_a = self.auth.register_user(
            "u-ctr-a", "centre_a", "CentrePass!A1", Role.CENTRE, centre_id="CTR-001"
        )
        self.centre_b = self.auth.register_user(
            "u-ctr-b", "centre_b", "CentrePass!B2", Role.CENTRE, centre_id="CTR-002"
        )

        future_exp = time.time() + 3600
        self.store.set_centre_binding(
            CentreCredentialBinding(centre_id="CTR-001", assigned_paper_id="PAPER-001", expires_at=future_exp)
        )
        self.store.set_centre_binding(
            CentreCredentialBinding(centre_id="CTR-002", assigned_paper_id="PAPER-002", expires_at=future_exp)
        )

        self.release_time = datetime.now(timezone.utc) - timedelta(seconds=5)
        self.store.set_release_state(
            PaperReleaseState(paper_id="PAPER-001", release_time_utc=self.release_time)
        )

    def test_01_invalid_credentials_rejected_and_module1_throttles(self) -> None:
        with self.assertRaises(AuthenticationError):
            self.auth.login("setter_a", "WrongPassword!", client_ip="10.0.0.5")

        with self.assertRaises(AuthenticationError):
            self.auth.login("nonexistent_user", "WrongPassword!", client_ip="10.0.0.5")

        # Trigger Module 1 brute-force lockout after 4 total failures from same IP
        for _ in range(2):
            with self.assertRaises(AuthenticationError):
                self.auth.login("setter_a", "WrongPassword!", client_ip="10.0.0.5")

        # Even valid credentials are now blocked by Module 1 lockout
        with self.assertRaises(AuthenticationError):
            self.auth.login("setter_a", "StrongPass!A1", client_ip="10.0.0.5")

    def test_02_expired_revoked_and_forged_tokens_rejected(self) -> None:
        now = time.time()
        tokens = self.auth.login("setter_a", "StrongPass!A1", client_ip="10.0.0.10", now=now)

        # Valid token works
        claims, session = self.auth.authenticate_request(tokens.access_token, now=now + 10)
        self.assertEqual(claims.user_id, "u-set-a")

        # Expired token rejected
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_request(tokens.access_token, now=now + 301)

        # Forged token rejected (tampered payload/signature)
        parts = tokens.access_token.split(".")
        forged = f"{parts[0]}.{parts[1][:-2]}aa.{parts[2]}"
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_request(forged, now=now + 10)

        # Refresh rotation revokes old refresh token
        refreshed = self.auth.refresh_session(tokens.refresh_token, client_ip="10.0.0.10", now=now + 20)
        with self.assertRaises(AuthenticationError):
            self.auth.refresh_session(tokens.refresh_token, client_ip="10.0.0.10", now=now + 25)

        # Session revocation rejects active access token
        self.auth.revoke_session(refreshed.session_id, client_ip="10.0.0.10", access_token=refreshed.access_token)
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_request(refreshed.access_token, now=now + 30)

    def test_03_privilege_escalation_blocked(self) -> None:
        tokens = self.auth.login("setter_a", "StrongPass!A1", client_ip="10.0.0.11")
        claims, session = self.auth.authenticate_request(tokens.access_token)

        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_admin_operation(claims, session)
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.record_trustee_approval(claims, session, "PAPER-001")
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_audit_read(claims, session)

        # Auditor cannot manage system or read/write questions
        aud_tokens = self.auth.login("auditor_1", "AuditPass!77", client_ip="10.0.0.12")
        aud_claims, aud_session = self.auth.authenticate_request(aud_tokens.access_token)
        self.auth.access_controller.authorize_audit_read(aud_claims, aud_session)
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_setter_question(aud_claims, aud_session, "u-set-a")

    def test_04_setter_cannot_access_another_setters_records(self) -> None:
        tokens_a = self.auth.login("setter_a", "StrongPass!A1", client_ip="10.0.0.13")
        claims_a, sess_a = self.auth.authenticate_request(tokens_a.access_token)

        # Setter A can read/write own question
        self.auth.access_controller.authorize_setter_question(claims_a, sess_a, "u-set-a", write=True)

        # Setter A cannot read or write Setter B's question (IDOR blocked)
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_setter_question(claims_a, sess_a, "u-set-b", write=False)

    def test_05_centre_a_cannot_access_centre_b_paper(self) -> None:
        # Satisfy 3-of-5 quorum for PAPER-001 and PAPER-002 first
        self.store.set_release_state(
            PaperReleaseState(paper_id="PAPER-002", release_time_utc=self.release_time)
        )
        for pid in ("PAPER-001", "PAPER-002"):
            for idx in range(1, 4):
                uid = f"u-tr-{idx}"
                code = TOTPVerifier.generate_code(self.trustee_secrets[uid])
                t = self.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", client_ip=f"10.0.1.{idx}", mfa_code=code)
                c, s = self.auth.authenticate_request(t.access_token)
                self.auth.access_controller.record_trustee_approval(c, s, pid)

        ctr_a_tokens = self.auth.login("centre_a", "CentrePass!A1", client_ip="10.0.2.1")
        ctr_a_claims, ctr_a_sess = self.auth.authenticate_request(ctr_a_tokens.access_token)

        # Centre A accessing own centre & assigned PAPER-001 succeeds
        self.auth.access_controller.authorize_centre_paper_access(
            ctr_a_claims, ctr_a_sess, "CTR-001", "PAPER-001", nonce="n-1", counter=1
        )

        # Replay of same nonce/counter is blocked
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_centre_paper_access(
                ctr_a_claims, ctr_a_sess, "CTR-001", "PAPER-001", nonce="n-1", counter=1
            )

        # Centre A tampering URL/ID to fetch Centre B's centre or PAPER-002 is blocked
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_centre_paper_access(
                ctr_a_claims, ctr_a_sess, "CTR-002", "PAPER-002", nonce="n-2", counter=2
            )
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_centre_paper_access(
                ctr_a_claims, ctr_a_sess, "CTR-001", "PAPER-002", nonce="n-3", counter=3
            )

    def test_06_forged_mfa_header_does_not_grant_admin_access(self) -> None:
        # Setter logs in (mfa_verified=False) and sends forged X-Admin-MFA-Verified: true through Module 1 ASGI middleware
        setter_tokens = self.auth.login("setter_a", "StrongPass!A1", client_ip="10.0.3.1")
        forged_headers = {"x-admin-mfa-verified": "true", "authorization": f"Bearer {setter_tokens.access_token}"}

        async def admin_endpoint(scope: Dict[str, Any], receive: Any, send: Any) -> None:
            hdrs = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            token = hdrs.get("authorization", "").removeprefix("Bearer ")
            try:
                claims, sess = self.auth.authenticate_request(token)
                self.auth.access_controller.authorize_admin_operation(claims, sess, client_headers=hdrs)
                status = 200
            except (AuthenticationError, AuthorizationError):
                status = 403
            await send({"type": "http.response.start", "status": status, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        middleware = GhostPaperSecurityMiddleware(admin_endpoint, gateway=self.gateway)
        sent: List[Dict[str, Any]] = []

        async def run() -> None:
            scope = {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/admin/system",
                "query_string": b"",
                "headers": [
                    (b"host", b"localhost"),
                    (b"authorization", f"Bearer {setter_tokens.access_token}".encode()),
                    (b"x-admin-mfa-verified", b"true"),
                ],
                "client": ("10.0.3.1", 40000),
            }

            async def recv() -> Dict[str, Any]:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def snd(msg: Dict[str, Any]) -> None:
                sent.append(msg)

            await middleware(scope, recv, snd)

        asyncio.run(run())
        self.assertEqual(sent[0]["status"], 403)

        # Also verify an admin without valid MFA cannot log in
        with self.assertRaises(AuthenticationError):
            self.auth.login("admin_1", "AdminPass!99", client_ip="10.0.3.2", mfa_code="000000")

        # Valid admin MFA login succeeds server-side
        valid_code = TOTPVerifier.generate_code(self.admin_secret)
        adm_tokens = self.auth.login("admin_1", "AdminPass!99", client_ip="10.0.3.2", mfa_code=valid_code)
        adm_claims, adm_sess = self.auth.authenticate_request(adm_tokens.access_token)
        self.auth.access_controller.authorize_admin_operation(adm_claims, adm_sess, client_headers=forged_headers)

    def test_07_08_09_trustee_quorum_and_release_time_policy(self) -> None:
        future_t = datetime.now(timezone.utc) + timedelta(hours=2)
        self.store.set_release_state(PaperReleaseState(paper_id="PAPER-FUTURE", release_time_utc=future_t))

        # Trustee 1 approves
        c1 = TOTPVerifier.generate_code(self.trustee_secrets["u-tr-1"])
        t1 = self.auth.login("trustee_1", "TrusteePass!10", client_ip="10.0.4.1", mfa_code=c1)
        cl1, s1 = self.auth.authenticate_request(t1.access_token)
        state = self.auth.access_controller.record_trustee_approval(cl1, s1, "PAPER-FUTURE")
        self.assertFalse(state.is_quorum_met())

        # Test 7: Duplicate approval from Trustee 1 is rejected
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.record_trustee_approval(cl1, s1, "PAPER-FUTURE")

        # Trustee 2 approves -> Test 8: 2 approvals cannot satisfy quorum
        c2 = TOTPVerifier.generate_code(self.trustee_secrets["u-tr-2"])
        t2 = self.auth.login("trustee_2", "TrusteePass!20", client_ip="10.0.4.2", mfa_code=c2)
        cl2, s2 = self.auth.authenticate_request(t2.access_token)
        state = self.auth.access_controller.record_trustee_approval(cl2, s2, "PAPER-FUTURE")
        self.assertEqual(len(state.approvals), 2)
        self.assertFalse(state.is_quorum_met())

        # Trustee 3 approves -> Test 9: 3 distinct approvals satisfy quorum
        c3 = TOTPVerifier.generate_code(self.trustee_secrets["u-tr-3"])
        t3 = self.auth.login("trustee_3", "TrusteePass!30", client_ip="10.0.4.3", mfa_code=c3)
        cl3, s3 = self.auth.authenticate_request(t3.access_token)
        state = self.auth.access_controller.record_trustee_approval(cl3, s3, "PAPER-FUTURE")
        self.assertEqual(len(state.approvals), 3)
        self.assertTrue(state.is_quorum_met())

        # Still NOT released before scheduled time T
        self.assertFalse(state.is_released(now=future_t - timedelta(minutes=1)))
        # Released at/after time T
        self.assertTrue(state.is_released(now=future_t))

    def test_10_admin_cannot_bypass_release_policy(self) -> None:
        code = TOTPVerifier.generate_code(self.admin_secret)
        adm_tokens = self.auth.login("admin_1", "AdminPass!99", client_ip="10.0.5.1", mfa_code=code)
        adm_claims, adm_sess = self.auth.authenticate_request(adm_tokens.access_token)

        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.record_trustee_approval(adm_claims, adm_sess, "PAPER-001")
        with self.assertRaises(AuthorizationError):
            self.auth.access_controller.authorize_centre_paper_access(
                adm_claims, adm_sess, "CTR-001", "PAPER-001", nonce="adm-1", counter=1
            )

    def test_11_auth_does_not_expose_question_plaintext(self) -> None:
        tokens = self.auth.login("setter_a", "StrongPass!A1", client_ip="10.0.6.1")
        serialized_tokens = json.dumps(
            {
                "session_id": tokens.session_id,
                "access_token": tokens.access_token,
                "refresh_token": tokens.refresh_token,
                "role": tokens.role.value,
            }
        )
        self.assertNotIn("question_text", serialized_tokens)
        self.assertNotIn("paper_content", serialized_tokens)
        audits = json.dumps(self.store.list_audits())
        self.assertNotIn("question_text", audits)
        self.assertNotIn("StrongPass!A1", audits)


if __name__ == "__main__":
    unittest.main(verbosity=2)
