"""Automated security tests for Ghost Paper Module 9: GHOST COMMAND."""

import json
import os
import sqlite3
import tempfile
import threading
import unittest

from auth_access import AuthService, AuthStateStore, AuthorizationError, Role, TOTPVerifier, TokenService
from crypto_security import LocalDevKMSProvider
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from security_monitoring import (
    GhostCommandEngine,
    IncidentSeverity,
    IncidentStatus,
    LocalTestNotificationAdapter,
    TamperEvidentAuditStore,
    VALID_SOURCE_MODULES,
)


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestModule9GhostCommand(unittest.TestCase):
    """Covers all 17 mandatory Module 9 tests."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "ghost_command.db")
        self.gateway = SecurityGateway(
            config=SecurityConfig(default_rate_limit=RateLimitRule(max_requests=500, window_seconds=60))
        )
        self.auth_store = AuthStateStore()
        self.auth = AuthService(
            gateway=self.gateway,
            store=self.auth_store,
            token_service=TokenService(SYNTHETIC_SIGNING_KEY),
        )
        self.kms = LocalDevKMSProvider(gateway=self.gateway)
        self.adm_secret = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        self.auth.register_user("u-aud-1", "auditor_1", "AuditPass!77", Role.AUDITOR)
        self.auth.register_user("u-set-1", "setter_1", "SetterPass!11", Role.SETTER)
        self.kms.create_signing_key("k-cmd", owner_id="u-adm-1", version="cmd-v1")

        self.store = TamperEvidentAuditStore(self.db_path, self.kms, "k-cmd", "u-adm-1")
        self.notifier = LocalTestNotificationAdapter()
        self.cmd = GhostCommandEngine(
            self.store, self.auth.access_controller, self.gateway, notifier=self.notifier
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def _login_auditor(self):
        tok = self.auth.login("auditor_1", "AuditPass!77", "10.11.0.1")
        return self.auth.authenticate_request(tok.access_token)

    def test_01_02_03_04_modules_1_to_8_ingested_redacted_and_verified(self) -> None:
        for idx, mod in enumerate(sorted(VALID_SOURCE_MODULES), start=1):
            ev, _ = self.cmd.ingest_event(
                event_id=f"ev-m{idx}",
                source_module=mod,
                category="SECURITY",
                severity=IncidentSeverity.LOW,
                action="health_check",
                result="ALLOW",
                correlation_id="corr-all-8",
                actor_id=f"actor-{idx}",
                metadata={
                    "password": "SuperSecretPassword!",
                    "question_text": "CONFIDENTIAL_QUESTION_BODY",
                    "encryption_key": "raw-aes-key",
                    "note": "Authorization: Bearer secret_jwt_token_123",
                },
            )
            self.assertEqual(ev.seq, idx)
            self.assertEqual(ev.correlation_id, "corr-all-8")

        report = self.cmd.verify_audit()
        self.assertTrue(report.chain_valid)
        self.assertEqual(report.total_events, 8)

        # Test 2: Verify redaction in persisted SQLite rows
        aud_c, aud_s = self._login_auditor()
        exported = json.dumps(self.cmd.export_audit_records(aud_c, aud_s))
        self.assertNotIn("SuperSecretPassword!", exported)
        self.assertNotIn("CONFIDENTIAL_QUESTION_BODY", exported)
        self.assertNotIn("raw-aes-key", exported)
        self.assertNotIn("secret_jwt_token_123", exported)

    def test_05_06_07_tamper_deletion_reordering_and_checkpoint_truncation_detected(self) -> None:
        for i in range(1, 5):
            self.cmd.ingest_event(
                f"ev-t-{i}", "M1_NETWORK", "NET", IncidentSeverity.LOW, "req", "ALLOW", "corr-t"
            )
        self.store.create_checkpoint()

        # Test 5: Modified audit record detected
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute("UPDATE gp_central_audit SET action = 'tampered' WHERE seq = 2")
        rep_mod = self.cmd.verify_audit()
        self.assertFalse(rep_mod.chain_valid)
        self.assertEqual(rep_mod.broken_at_seq, 2)

        # Restore seq 2, then Test 6: Deleted middle record detected
        with conn:
            conn.execute("UPDATE gp_central_audit SET action = 'req' WHERE seq = 2")
            conn.execute("DELETE FROM gp_central_audit WHERE seq = 3")
        rep_del = self.cmd.verify_audit()
        self.assertFalse(rep_del.chain_valid)

        # Test 7: Signed checkpoint detects tail truncation even if last rows are deleted
        conn2_path = os.path.join(self.tmpdir.name, "trunc.db")
        s2 = TamperEvidentAuditStore(conn2_path, self.kms, "k-cmd", "u-adm-1")
        cmd2 = GhostCommandEngine(s2, self.auth.access_controller, self.gateway)
        for i in range(1, 4):
            cmd2.ingest_event(f"tr-{i}", "M2_AUTH", "AUTH", IncidentSeverity.LOW, "login", "ALLOW", "c-tr")
        s2.create_checkpoint()
        c2 = sqlite3.connect(conn2_path)
        with c2:
            c2.execute("DELETE FROM gp_central_audit WHERE seq = 3")
        c2.close()
        rep_trunc = s2.verify_integrity()
        self.assertFalse(rep_trunc.chain_valid)
        self.assertFalse(rep_trunc.checkpoints_valid)
        self.assertIn("truncated", rep_trunc.failure_reason.lower())
        s2.close()
        conn.close()

    def test_08_09_concurrent_ingestion_and_idempotency(self) -> None:
        errors: list[Exception] = []

        def worker(tid: int) -> None:
            try:
                for j in range(5):
                    self.cmd.ingest_event(
                        event_id=f"conc-{tid}-{j}",
                        source_module="M1_NETWORK",
                        category="NET",
                        severity=IncidentSeverity.LOW,
                        action="api_call",
                        result="ALLOW",
                        correlation_id=f"c-{tid}",
                    )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        # Test 9: Duplicate event_id handled idempotently
        _, dup_incidents = self.cmd.ingest_event(
            "conc-0-0", "M1_NETWORK", "NET", IncidentSeverity.LOW, "api_call", "ALLOW", "c-0"
        )
        self.assertEqual(dup_incidents, [])
        rep = self.cmd.verify_audit()
        self.assertTrue(rep.chain_valid)
        self.assertEqual(rep.total_events, 20)

    def test_10_scenario_a_suspicious_administrator_correlated(self) -> None:
        self.cmd.ingest_event("sa-1", "M2_AUTH", "AUTH", IncidentSeverity.MEDIUM, "unusual_login", "ALLOW", "corr-sa", actor_id="u-adm-1", role="admin")
        self.cmd.ingest_event("sa-2", "M6_INSIDER", "BEHAVIOUR", IncidentSeverity.HIGH, "bulk_question_access", "ALLOW", "corr-sa", actor_id="u-adm-1", role="admin")
        _, incs = self.cmd.ingest_event("sa-3", "M7_GENERATION", "GEN", IncidentSeverity.HIGH, "paper_regeneration_attempt", "BLOCK", "corr-sa", actor_id="u-adm-1", role="admin")

        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0].rule_id, "CORR_SUSPICIOUS_ADMIN")
        self.assertEqual(incs[0].severity, IncidentSeverity.CRITICAL)
        self.assertEqual(set(incs[0].affected_modules), {"M2_AUTH", "M6_INSIDER", "M7_GENERATION"})
        self.assertGreaterEqual(len(self.notifier.sent_notifications), 1)

    def test_11_scenario_b_insider_leak_timeline(self) -> None:
        self.cmd.ingest_event("sb-1", "M6_INSIDER", "BEHAVIOUR", IncidentSeverity.MEDIUM, "unusual_setter_activity", "ALLOW", "corr-sb", actor_id="u-set-x", role="setter", source_timestamp_iso="2026-12-10T09:00:00+00:00")
        self.cmd.ingest_event("sb-2", "M3_DATABASE", "DB", IncidentSeverity.HIGH, "suspicious_access", "DENY", "corr-sb", actor_id="u-set-x", role="setter", source_timestamp_iso="2026-12-10T09:05:00+00:00")
        _, incs = self.cmd.ingest_event("sb-3", "M8_FORENSICS", "FORENSICS", IncidentSeverity.CRITICAL, "forensic_leak_match", "ALLOW", "corr-sb", actor_id="u-set-x", paper_id="PAPER-A", source_timestamp_iso="2026-12-10T09:10:00+00:00")

        leak_inc = next(i for i in incs if i.rule_id == "CORR_INSIDER_LEAK")
        self.assertEqual(leak_inc.severity, IncidentSeverity.CRITICAL)
        self.assertEqual(len(leak_inc.timeline), 3)
        self.assertEqual(leak_inc.timeline[0]["event_id"], "sb-1")
        self.assertEqual(leak_inc.timeline[2]["event_id"], "sb-3")

    def test_12_scenario_c_offline_centre_attack_detected(self) -> None:
        self.cmd.ingest_event("sc-1", "M5_HARDWARE", "HW", IncidentSeverity.HIGH, "device_identity_change", "BLOCK", "corr-sc", centre_id="CTR-099", device_id="DEV-99")
        self.cmd.ingest_event("sc-2", "M5_HARDWARE", "HW", IncidentSeverity.HIGH, "invalid_release_authorisation", "BLOCK", "corr-sc", centre_id="CTR-099", device_id="DEV-99")
        self.cmd.ingest_event("sc-3", "M5_HARDWARE", "HW", IncidentSeverity.HIGH, "replay_attempt", "BLOCK", "corr-sc", centre_id="CTR-099", device_id="DEV-99")
        _, incs = self.cmd.ingest_event("sc-4", "M5_HARDWARE", "HW", IncidentSeverity.CRITICAL, "clock_rollback", "BLOCK", "corr-sc", centre_id="CTR-099", device_id="DEV-99")

        off_inc = next(i for i in incs if i.rule_id == "CORR_OFFLINE_CENTRE_ATTACK")
        self.assertEqual(off_inc.severity, IncidentSeverity.CRITICAL)
        self.assertIn("CTR-099", off_inc.affected_centres)
        self.assertEqual(len(off_inc.timeline), 4)

    def test_13_14_scenario_d_trustee_abuse_and_severity(self) -> None:
        self.cmd.ingest_event("sd-1", "M2_AUTH", "AUTH", IncidentSeverity.MEDIUM, "approval_failure", "DENY", "corr-sd", actor_id="u-tr-2", role="trustee")
        _, incs1 = self.cmd.ingest_event("sd-2", "M2_AUTH", "AUTH", IncidentSeverity.HIGH, "duplicate_trustee_approval", "DENY", "corr-sd", actor_id="u-tr-2", role="trustee")
        self.assertEqual(incs1[0].rule_id, "CORR_TRUSTEE_ABUSE")
        self.assertEqual(incs1[0].severity, IncidentSeverity.HIGH)

        _, incs2 = self.cmd.ingest_event("sd-3", "M4_KMS", "KMS", IncidentSeverity.HIGH, "suspicious_trustee_approval", "BLOCK", "corr-sd", actor_id="u-tr-2", role="trustee")
        self.assertEqual(incs2[0].severity, IncidentSeverity.CRITICAL)
        self.assertEqual(incs2[0].incident_id, incs1[0].incident_id)  # Deduplicated!

    def test_15_16_rbac_false_positive_resolution_preserves_evidence(self) -> None:
        self.cmd.ingest_event("sa-1", "M2_AUTH", "AUTH", IncidentSeverity.MEDIUM, "unusual_login", "ALLOW", "c1", actor_id="u-adm-1")
        self.cmd.ingest_event("sa-2", "M6_INSIDER", "BEHAVIOUR", IncidentSeverity.HIGH, "bulk_question_access", "ALLOW", "c1", actor_id="u-adm-1")
        _, incs = self.cmd.ingest_event("sa-3", "M7_GENERATION", "GEN", IncidentSeverity.HIGH, "paper_regeneration_attempt", "BLOCK", "c1", actor_id="u-adm-1")
        inc = incs[0]

        # Test 15: Setter cannot export audits or update incidents
        set_tok = self.auth.login("setter_1", "SetterPass!11", "10.11.0.2")
        set_c, set_s = self.auth.authenticate_request(set_tok.access_token)
        with self.assertRaises(AuthorizationError):
            self.cmd.export_audit_records(set_c, set_s)
        with self.assertRaises(AuthorizationError):
            self.cmd.update_incident(set_c, set_s, inc.incident_id, IncidentStatus.FALSE_POSITIVE)

        # Test 16: Auditor resolves false positive without deleting underlying audit events
        aud_c, aud_s = self._login_auditor()
        updated = self.cmd.update_incident(
            aud_c, aud_s, inc.incident_id, IncidentStatus.FALSE_POSITIVE, "Verified drill", "u-aud-1"
        )
        self.assertEqual(updated.status, IncidentStatus.FALSE_POSITIVE)
        rep = self.cmd.verify_audit()
        self.assertTrue(rep.chain_valid)
        self.assertEqual(rep.total_events, 3)

    def test_17_application_restart_preserves_audit_verification(self) -> None:
        self.cmd.ingest_event("rst-1", "M1_NETWORK", "NET", IncidentSeverity.LOW, "ping", "ALLOW", "c-rst")
        self.cmd.ingest_event("rst-2", "M3_DATABASE", "DB", IncidentSeverity.LOW, "query", "ALLOW", "c-rst")
        self.store.create_checkpoint()
        self.store.close()

        # Simulate application restart by opening a fresh TamperEvidentAuditStore on same DB
        restarted_store = TamperEvidentAuditStore(self.db_path, self.kms, "k-cmd", "u-adm-1")
        restarted_cmd = GhostCommandEngine(restarted_store, self.auth.access_controller, self.gateway)
        rep = restarted_cmd.verify_audit()
        self.assertTrue(rep.chain_valid)
        self.assertTrue(rep.checkpoints_valid)
        self.assertEqual(rep.total_events, 2)
        self.assertEqual(rep.total_checkpoints, 1)
        restarted_store.close()
        # Re-open self.store cleanly for tearDown
        self.store = TamperEvidentAuditStore(self.db_path, self.kms, "k-cmd", "u-adm-1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
