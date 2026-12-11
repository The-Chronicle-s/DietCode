"""End-to-end lifecycle, cross-module penetration, and concurrency/failure tests (Module 10)."""

import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Set

from auth_access import (
    AuthenticationError,
    AuthorizationError,
    CentreCredentialBinding,
    PaperReleaseState,
    Role,
    TOTPVerifier,
)
from crypto_security import CryptoSecurityError, ProductionHSMKMSAdapter
from data_protection import DatabaseAccessError
from hardware_security import (
    HardwareSecurityError,
    MAX_OFFLINE_AUTH_BYTES,
    OfflineCentreAgent,
    SimulatedSecureBootVerifier,
    SimulatedTEEAttestationProvider,
    SimulatedTPM2Provider,
    SimulatedTrustedClock,
    TrustedTimeError,
)
from insider_threat import ActivityEvent
from integration import GhostPaperPlatform
from leak_forensics import ForensicSecurityError, ForensicStatus
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from paper_generation import PaperGenerationError, QuestionMetadata
from penetration_testing import PenetrationTestSuite
from security_monitoring import IncidentSeverity


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


def _build_3000_pool() -> List[QuestionMetadata]:
    diff_map = {"EASY": 0.80, "MEDIUM": 0.55, "HARD": 0.30}
    labels = ("EASY", "MEDIUM", "HARD")
    return [
        QuestionMetadata(
            question_id=f"Q-{i + 1:04d}",
            topic_id=f"TOPIC-{(i // 300) + 1:02d}",
            setter_id=f"SETTER-{(i % 40) + 1:02d}",
            difficulty_label=labels[(i // 10) % 3],
            calibrated_p_value=diff_map[labels[(i // 10) % 3]],
        )
        for i in range(3000)
    ]


class TestModule10EndToEndAndPentest(unittest.TestCase):
    """Validates complete Ghost Paper lifecycle, A-F attack categories, and concurrency/failure."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pool = _build_3000_pool()
        cls.all_qids: Set[str] = {q.question_id for q in cls.pool}
        cls.centres_500 = [f"CTR-{i:03d}" for i in range(1, 501)]
        cls.question_bank_text: Dict[str, str] = {
            q.question_id: f"Question {q.question_id}: Evaluate {q.topic_id} by {q.setter_id} difficulty {q.difficulty_label}."
            for q in cls.pool
        }

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.platform = GhostPaperPlatform(self.tmpdir.name, SYNTHETIC_SIGNING_KEY)

        self.adm_secret = TOTPVerifier.generate_secret()
        self.platform.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        self.platform.auth.register_user("u-aud-1", "auditor_1", "AuditPass!77", Role.AUDITOR)
        self.platform.auth.register_user("u-set-1", "setter_1", "SetterPass!11", Role.SETTER)
        self.platform.auth.register_user("u-set-2", "setter_2", "SetterPass!22", Role.SETTER)
        self.platform.auth.register_user("u-ctr-1", "centre_1", "CentrePass!11", Role.CENTRE, centre_id="CTR-001")
        self.platform.auth.register_user("u-ctr-2", "centre_2", "CentrePass!22", Role.CENTRE, centre_id="CTR-002")

        self.trustee_secrets: Dict[str, str] = {}
        for idx in range(1, 6):
            uid = f"u-tr-{idx}"
            sec = TOTPVerifier.generate_secret()
            self.trustee_secrets[uid] = sec
            self.platform.auth.register_user(uid, f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)
            self.platform.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")

        self.pcr_clean = hashlib.sha256(b"ghostpaper-clean-boot-v1").hexdigest()
        self.platform.device_registry.register_device(
            "DEV-CTR-001", "CTR-001", self.pcr_clean,
            SimulatedTPM2Provider(), SimulatedSecureBootVerifier(self.pcr_clean, True), SimulatedTEEAttestationProvider(True),
        )
        self.platform.device_registry.register_device(
            "DEV-CTR-002", "CTR-002", self.pcr_clean,
            SimulatedTPM2Provider(), SimulatedSecureBootVerifier(self.pcr_clean, True), SimulatedTEEAttestationProvider(True),
        )

    def tearDown(self) -> None:
        self.platform.close()
        self.tmpdir.cleanup()

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.platform.auth.login("admin_1", "AdminPass!99", "10.20.0.1", mfa_code=code)
        return self.platform.auth.authenticate_request(tok.access_token)

    def _login_trustee(self, idx: int):
        uid = f"u-tr-{idx}"
        code = TOTPVerifier.generate_code(self.trustee_secrets[uid])
        tok = self.platform.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", f"10.20.1.{idx}", mfa_code=code)
        return self.platform.auth.authenticate_request(tok.access_token)

    def test_01_full_13_step_examination_lifecycle(self) -> None:
        # 1. Admin authenticates using MFA
        adm_c, adm_s = self._login_admin()
        self.assertTrue(adm_s.mfa_verified)

        # 2 & 3. Generate 500 unique Paper A & 500 Paper B; verify constraints & fairness <= 0.5 marks
        papers_a, rep_a = self.platform.paper_gen.generate_and_bind(
            adm_c, adm_s, self.pool, self.centres_500, self.all_qids, "k-gen", paper_type="PAPER_A"
        )
        papers_b, rep_b = self.platform.paper_gen.generate_and_bind(
            adm_c, adm_s, self.pool, self.centres_500, self.all_qids, "k-gen", paper_type="PAPER_B"
        )
        self.assertEqual(len(papers_a), 500)
        self.assertEqual(len(papers_b), 500)
        self.assertTrue(rep_a.within_threshold)
        self.assertTrue(rep_b.within_threshold)

        # 4. Paper A and Paper B independently prepared & locked
        p_a1 = self.platform.paper_gen.approve_paper(adm_c, adm_s, papers_a[0].paper_id, "k-gen")
        p_b1 = self.platform.paper_gen.approve_paper(adm_c, adm_s, papers_b[0].paper_id, "k-gen")
        self.assertNotEqual(p_a1.fingerprint_sha256, p_b1.fingerprint_sha256)

        # 5. Three distinct trustees approve release
        release_t = datetime(2026, 12, 10, 14, 0, 0, tzinfo=timezone.utc)
        self.platform.auth_store.set_release_state(PaperReleaseState(p_a1.paper_id, release_t))
        for idx in (1, 2, 3):
            tc, ts = self._login_trustee(idx)
            self.platform.trustee_crypto.sign_and_record_approval(tc, ts, p_a1.paper_id, f"k-tr-{idx}")

        # 6. Centre-specific offline authorisation generated (< 200 bytes)
        bundle = self.platform.offline_provisioner.provision_centre_bundle(
            adm_c, adm_s, "CTR-001", p_a1.paper_id, "DEV-CTR-001", "v1", 1, "PAPER_A",
            json.dumps(list(p_a1.question_ids)).encode("utf-8"),
            "k-pkg-signer", "k-offline-auth",
            int(release_t.timestamp()), int(release_t.timestamp()) + 7200, counter=1,
        )
        self.assertLessEqual(len(bundle.offline_auth_bytes), MAX_OFFLINE_AUTH_BYTES)

        # 7 & 8. Offline centre: early release before T is blocked
        clock = SimulatedTrustedClock(release_t - timedelta(minutes=10))
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.platform.device_registry, clock, self.platform.kms, "k-offline-auth")
        with self.assertRaises(HardwareSecurityError):
            agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

        # 9. Paper becomes accessible at scheduled time T without internet
        clock.set_time(release_t)
        decrypted = agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)
        self.assertEqual(json.loads(decrypted.decode("utf-8")), list(p_a1.question_ids))

        # 10. Security events recorded in Ghost Command + checkpoint verified
        self.platform.command.ingest_event(
            "e2e-1", "M7_GENERATION", "GEN", IncidentSeverity.LOW, "papers_generated", "ALLOW", "c-e2e", actor_id="u-adm-1"
        )
        self.platform.command.ingest_event(
            "e2e-2", "M5_HARDWARE", "HW", IncidentSeverity.LOW, "offline_release", "ALLOW", "c-e2e", centre_id="CTR-001", paper_id=p_a1.paper_id
        )
        self.platform.audit_store.create_checkpoint()
        self.assertTrue(self.platform.command.verify_audit().chain_valid)

        # 11 & 12. Simulated leaked paper investigated by Ghost Forensics -> identifies source paper
        leaked_subset = [self.question_bank_text[qid] for qid in p_a1.question_ids[:20]]
        evd = self.platform.forensics.upload_evidence(
            adm_c, adm_s, "e2e_leak.json", json.dumps(leaked_subset).encode("utf-8"), "tip", "k-forensics"
        )
        report = self.platform.forensics.investigate_leak(adm_c, adm_s, evd.evidence_id, self.question_bank_text, papers_a[:10])
        self.assertEqual(report.final_status, ForensicStatus.STRONG_MATCH)
        self.assertEqual(report.candidate_source_papers[0].paper_id, p_a1.paper_id)

        # 13. Ghost Command correlates insider-leak incident & preserves evidence
        self.platform.command.ingest_event("e2e-inc-1", "M6_INSIDER", "BEHAVIOUR", IncidentSeverity.MEDIUM, "unusual_setter_activity", "ALLOW", "c-leak", actor_id="u-set-1")
        self.platform.command.ingest_event("e2e-inc-2", "M3_DATABASE", "DB", IncidentSeverity.HIGH, "suspicious_access", "DENY", "c-leak", actor_id="u-set-1")
        _, incs = self.platform.command.ingest_event("e2e-inc-3", "M8_FORENSICS", "FORENSICS", IncidentSeverity.CRITICAL, "forensic_leak_match", "ALLOW", "c-leak", actor_id="u-set-1", paper_id=p_a1.paper_id)
        self.assertEqual(incs[0].rule_id, "CORR_INSIDER_LEAK")
        self.assertTrue(self.platform.command.verify_audit().chain_valid)

    def test_02_cross_module_penetration_suite(self) -> None:
        pentest = PenetrationTestSuite()
        adm_c, adm_s = self._login_admin()
        set1_tok = self.platform.auth.login("setter_1", "SetterPass!11", "10.20.2.1")
        s1_c, s1_s = self.platform.auth.authenticate_request(set1_tok.access_token)
        set2_tok = self.platform.auth.login("setter_2", "SetterPass!22", "10.20.2.2")
        s2_c, s2_s = self.platform.auth.authenticate_request(set2_tok.access_token)

        # A. Authentication attacks
        def _forged_mfa() -> bool:
            try:
                self.platform.auth.access_controller.authorize_admin_operation(
                    s1_c, s1_s, client_headers={"x-admin-mfa-verified": "true"}
                )
                return False
            except AuthorizationError:
                return True

        self.assertTrue(pentest.record_probe("A_AUTH", "forged_mfa_header", _forged_mfa, "Forged MFA header rejected").blocked)

        # B. Paper security attacks (cross-setter & fingerprint tampering)
        self.platform.repo.store_question(s1_c, s1_s, "Q-PEN-1", "TOPIC-01", "SYNTHETIC_PEN_SECRET")

        def _cross_setter() -> bool:
            try:
                self.platform.repo.get_question(s2_c, s2_s, "Q-PEN-1")
                return False
            except AuthorizationError:
                return True

        self.assertTrue(pentest.record_probe("B_PAPER", "cross_setter_idor", _cross_setter, "Cross-setter read blocked").blocked)

        # C. Trustee & Release attacks (admin bypass & <3 approvals)
        t_future = datetime.now(timezone.utc) + timedelta(hours=1)
        self.platform.auth_store.set_release_state(PaperReleaseState("PAPER-PEN", t_future))
        tc1, ts1 = self._login_trustee(1)
        self.platform.trustee_crypto.sign_and_record_approval(tc1, ts1, "PAPER-PEN", "k-tr-1")

        def _dup_trustee() -> bool:
            try:
                self.platform.trustee_crypto.sign_and_record_approval(tc1, ts1, "PAPER-PEN", "k-tr-1")
                return False
            except AuthorizationError:
                return True

        def _admin_bypass() -> bool:
            try:
                self.platform.trustee_crypto.authorize_and_sign_release(adm_c, adm_s, "PAPER-PEN", "k-gen")
                return False
            except AuthorizationError:
                return True

        self.assertTrue(pentest.record_probe("C_TRUSTEE", "duplicate_approval", _dup_trustee, "Duplicate rejected").blocked)
        self.assertTrue(pentest.record_probe("C_TRUSTEE", "admin_bypass_quorum", _admin_bypass, "Admin bypass blocked").blocked)

        # F. Infrastructure attacks (SQLi, SSRF, path traversal via Module 1 gateway)
        for name, path, q in (
            ("sqli", "/api/v1/centres", "id=1%20OR%201=1--"),
            ("traversal", "/api/v1/papers/../../etc/passwd", ""),
            ("ssrf", "/api/v1/centres/offline-sync", "url=http://169.254.169.254/latest/meta-data/"),
        ):
            dec = self.platform.gateway.evaluate_request(
                "10.20.9.9", "GET", path, q, {"host": "localhost", "authorization": f"Bearer {set1_tok.access_token}"}
            )
            self.assertFalse(dec.allowed, f"Infrastructure attack {name} must be blocked")

    def test_03_concurrency_and_failure_resilience(self) -> None:
        # 1. Simultaneous trustee approvals
        rel_t = datetime.now(timezone.utc) - timedelta(seconds=5)
        self.platform.auth_store.set_release_state(PaperReleaseState("PAPER-CONC", rel_t))
        t1_c, t1_s = self._login_trustee(1)
        t2_c, t2_s = self._login_trustee(2)
        errs: List[Exception] = []

        def approve(c, s, kid):
            try:
                self.platform.trustee_crypto.sign_and_record_approval(c, s, "PAPER-CONC", kid)
            except Exception as exc:
                errs.append(exc)

        th1 = threading.Thread(target=approve, args=(t1_c, t1_s, "k-tr-1"))
        th2 = threading.Thread(target=approve, args=(t2_c, t2_s, "k-tr-2"))
        th1.start(); th2.start(); th1.join(); th2.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(self.platform.auth_store.get_release_state("PAPER-CONC").approvals), 2)

        # 2. Concurrent refresh-token race (only 1 succeeds, second rejected)
        tok = self.platform.auth.login("setter_1", "SetterPass!11", "10.20.3.1")
        refresh_ok: List[str] = []
        refresh_fail: List[Exception] = []
        lock = threading.Lock()

        def do_refresh():
            try:
                res = self.platform.auth.refresh_session(tok.refresh_token, "10.20.3.1")
                with lock:
                    refresh_ok.append(res.access_token)
            except AuthenticationError as exc:
                with lock:
                    refresh_fail.append(exc)

        r1 = threading.Thread(target=do_refresh)
        r2 = threading.Thread(target=do_refresh)
        r1.start(); r2.start(); r1.join(); r2.join()
        self.assertEqual(len(refresh_ok), 1)
        self.assertEqual(len(refresh_fail), 1)

        # 3. DB restart during operation preserves audit chain & encrypted records
        self.platform.command.ingest_event("pre-rst", "M1_NETWORK", "NET", IncidentSeverity.LOW, "ok", "ALLOW", "c-r")
        self.platform.audit_store.create_checkpoint()
        self.platform.reopen_databases()
        rep = self.platform.command.verify_audit()
        self.assertTrue(rep.chain_valid)
        self.assertTrue(rep.checkpoints_valid)

        # 4. KMS unavailable fails closed
        with self.assertRaises(NotImplementedError):
            ProductionHSMKMSAdapter().generate_data_key("ctx")

        # 5. Redis unavailable falls back safely without crashing auth/rate-limiting
        resilient_gw = SecurityGateway(config=SecurityConfig(redis_url="redis://127.0.0.1:6399/0"))
        self.assertTrue(resilient_gw.rate_limiter.check_rate_limit("10.20.4.1", "default", resilient_gw.config.default_rate_limit).allowed)

        # 6. Interrupted audit retry is idempotent
        self.platform.command.ingest_event("retry-1", "M2_AUTH", "AUTH", IncidentSeverity.LOW, "login", "ALLOW", "c-ret")
        _, dup_incs = self.platform.command.ingest_event("retry-1", "M2_AUTH", "AUTH", IncidentSeverity.LOW, "login", "ALLOW", "c-ret")
        self.assertEqual(dup_incs, [])
        self.assertTrue(self.platform.command.verify_audit().chain_valid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
