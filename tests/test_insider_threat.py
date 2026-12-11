"""Automated security tests for Ghost Paper Module 6: Insider Threat Detection."""

import json
import unittest
from datetime import datetime, timedelta, timezone

from auth_access import AuthService, AuthStateStore, Role, TOTPVerifier, TokenService
from crypto_security import LocalDevKMSProvider
from insider_threat import (
    ActivityEvent,
    AlertAndEvidenceManager,
    AlertStatus,
    InsiderThreatDetector,
    Severity,
    UserBaseline,
)
from network_security import RateLimitRule, SecurityConfig, SecurityGateway


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestModule6InsiderThreatDetection(unittest.TestCase):
    """Covers all 14 mandatory Module 6 security tests using synthetic telemetry."""

    def setUp(self) -> None:
        self.gateway = SecurityGateway(
            config=SecurityConfig(default_rate_limit=RateLimitRule(max_requests=200, window_seconds=60))
        )
        self.store = AuthStateStore()
        self.auth = AuthService(
            gateway=self.gateway,
            store=self.store,
            token_service=TokenService(SYNTHETIC_SIGNING_KEY),
        )
        self.kms = LocalDevKMSProvider(gateway=self.gateway)
        self.adm_secret = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        self.auth.register_user("u-aud-1", "auditor_1", "AuditPass!77", Role.AUDITOR)
        self.kms.create_signing_key("k-evidence", owner_id="u-adm-1", version="ev-v1")

        self.detector = InsiderThreatDetector(window_minutes=30, bulk_read_threshold=10)
        self.detector.register_baseline(
            UserBaseline(
                actor_id="u-set-a",
                assigned_topics=frozenset({"Algorithms"}),
                normal_hours_utc=(8, 20),
                avg_window_reads=3.0,
                std_window_reads=1.5,
            )
        )
        self.detector.register_baseline(
            UserBaseline(
                actor_id="u-ctr-offline-1",
                assigned_centre_id="CTR-OFF-001",
                normal_hours_utc=(7, 19),
            )
        )

        self.mgr = AlertAndEvidenceManager(
            detector=self.detector,
            gateway=self.gateway,
            access_controller=self.auth.access_controller,
            kms=self.kms,
            evidence_signing_key_id="k-evidence",
            evidence_signer_actor_id="u-adm-1",
            alert_threshold=25,
        )
        self.base_time = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)

    def _ev(self, idx: int, actor: str, role: str, action: str, **kwargs) -> ActivityEvent:
        return ActivityEvent(
            event_id=f"ev-{idx}-{action}",
            timestamp_utc=self.base_time + timedelta(seconds=idx),
            actor_id=actor,
            role=role,
            action=action,
            **kwargs,
        )

    def test_01_normal_setter_activity_no_critical_alert(self) -> None:
        for i in range(3):
            assessment, alert = self.mgr.process_event(
                self._ev(i, "u-set-a", "setter", "question_read", resource_id=f"Q-{i}", topic="Algorithms")
            )
            self.assertNotEqual(assessment.severity, Severity.CRITICAL)
            self.assertIsNone(alert)

    def test_02_bulk_question_access_triggers_alert(self) -> None:
        last_alert = None
        for i in range(12):
            _, alert = self.mgr.process_event(
                self._ev(i, "u-set-a", "setter", "question_read", resource_id=f"Q-{i}", topic="Algorithms")
            )
            if alert:
                last_alert = alert
        self.assertIsNotNone(last_alert)
        rule_ids = {r.rule_id for r in last_alert.assessment.triggered_rules}
        self.assertTrue("R01_BULK_QUESTION_ACCESS" in rule_ids or "R01_STATISTICAL_READ_SPIKE" in rule_ids)

    def test_03_cross_setter_restricted_access_detected(self) -> None:
        assessment, alert = self.mgr.process_event(
            self._ev(1, "u-set-a", "setter", "question_read_denied", resource_id="Q-B-99", topic="Crypto", success=False)
        )
        self.assertIsNotNone(alert)
        self.assertIn(assessment.severity, (Severity.HIGH, Severity.CRITICAL))
        self.assertIn("R03_CROSS_SETTER_ACCESS", {r.rule_id for r in assessment.triggered_rules})

    def test_04_suspicious_admin_operations_detected(self) -> None:
        a1, al1 = self.mgr.process_event(
            self._ev(1, "u-adm-1", "admin", "db_bulk_export_blocked", success=False)
        )
        self.assertIsNotNone(al1)
        self.assertEqual(a1.severity, Severity.CRITICAL)

        a2, al2 = self.mgr.process_event(
            self._ev(2, "u-adm-1", "admin", "admin_policy_bypass_attempt", success=False)
        )
        self.assertIsNotNone(al2)
        self.assertIn("R06_SUSPICIOUS_PAPER_OR_ADMIN_ACTION", {r.rule_id for r in a2.triggered_rules})

    def test_05_unusual_trustee_approval_activity_detected(self) -> None:
        assessment, alert = self.mgr.process_event(
            self._ev(1, "u-tr-1", "trustee", "duplicate_trustee_approval", resource_id="PAPER-A", success=False)
        )
        self.assertIsNotNone(alert)
        self.assertIn("R07_UNUSUAL_TRUSTEE_BEHAVIOUR", {r.rule_id for r in assessment.triggered_rules})

    def test_06_repeated_cross_centre_access_detected(self) -> None:
        self.mgr.process_event(
            self._ev(1, "u-ctr-a", "centre", "cross_centre_attempt", centre_id="CTR-002", success=False)
        )
        assessment, alert = self.mgr.process_event(
            self._ev(2, "u-ctr-a", "centre", "cross_centre_attempt", centre_id="CTR-002", success=False)
        )
        self.assertIsNotNone(alert)
        self.assertIn(assessment.severity, (Severity.HIGH, Severity.CRITICAL))
        self.assertIn("R10_CROSS_CENTRE_PROBING", {r.rule_id for r in assessment.triggered_rules})

    def test_07_suspicious_device_changes_detected(self) -> None:
        assessment, alert = self.mgr.process_event(
            self._ev(1, "u-ctr-a", "centre", "suspicious_device_replacement", device_id="DEV-NEW-99", success=False)
        )
        self.assertIsNotNone(alert)
        self.assertIn("R11_SUSPICIOUS_DEVICE_CHANGE", {r.rule_id for r in assessment.triggered_rules})

    def test_08_audit_tampering_attempts_detected(self) -> None:
        assessment, alert = self.mgr.process_event(
            self._ev(1, "u-adm-1", "admin", "audit_tamper_attempt", success=False)
        )
        self.assertIsNotNone(alert)
        self.assertEqual(assessment.severity, Severity.CRITICAL)
        self.assertIn("R12_AUDIT_TAMPER_ATTEMPT", {r.rule_id for r in assessment.triggered_rules})

    def test_09_10_11_14_explanations_review_false_positive_and_evidence_chain(self) -> None:
        # Trigger an alert (e.g., off-hours + out-of-topic read that turns out to be authorised maintenance)
        off_hours_event = ActivityEvent(
            event_id="ev-fp-1",
            timestamp_utc=datetime(2026, 12, 10, 23, 0, 0, tzinfo=timezone.utc),
            actor_id="u-set-a",
            role="setter",
            action="question_read",
            resource_id="Q-10",
            topic="Crypto",
            success=True,
        )
        assessment, alert = self.mgr.process_event(off_hours_event)
        self.assertIsNotNone(alert)
        # Test 9: Explainable rules and investigative disclaimer
        self.assertGreaterEqual(len(assessment.triggered_rules), 2)
        self.assertTrue(all(r.explanation for r in assessment.triggered_rules))
        self.assertIn("not proof of misconduct", assessment.investigative_note)

        # Test 10 & 11: Auditor reviews, acknowledges, and resolves false positive
        aud_tok = self.auth.login("auditor_1", "AuditPass!77", "10.8.0.1")
        aud_c, aud_s = self.auth.authenticate_request(aud_tok.access_token)
        alerts = self.mgr.list_alerts(aud_c, aud_s)
        self.assertEqual(len(alerts), 1)

        resolved = self.mgr.review_alert(
            aud_c,
            aud_s,
            alert.alert_id,
            AlertStatus.RESOLVED_FALSE_POSITIVE,
            "Verified setter topic reassignment.",
        )
        self.assertEqual(resolved.status, AlertStatus.RESOLVED_FALSE_POSITIVE)
        self.assertEqual(resolved.reviewed_by, "u-aud-1")

        # Test 14: Evidence chain & Ed25519 checkpoints remain verifiable after review
        self.assertTrue(self.mgr.verify_evidence_chain())
        self.assertEqual(len(self.mgr.get_evidence_records()), 2)

    def test_12_detection_does_not_expose_plaintext_or_secrets(self) -> None:
        self.mgr.process_event(
            self._ev(1, "u-adm-1", "admin", "db_bulk_export_blocked", resource_id="PAPER-A", success=False)
        )
        logs = json.dumps(self.gateway.logger.events)
        self.assertNotIn("AdminPass!99", logs)
        self.assertNotIn("question_text", logs)
        self.assertNotIn("BEGIN PRIVATE KEY", logs)

    def test_13_normal_offline_centre_sync_no_critical_alert(self) -> None:
        # Even at 04:00 UTC before exam start, legitimate offline sync for assigned centre scores 0
        sync_ev = ActivityEvent(
            event_id="ev-sync-1",
            timestamp_utc=datetime(2026, 12, 10, 4, 0, 0, tzinfo=timezone.utc),
            actor_id="u-ctr-offline-1",
            role="centre",
            action="offline_centre_sync",
            centre_id="CTR-OFF-001",
            device_id="DEV-OFF-001",
            success=True,
        )
        assessment, alert = self.mgr.process_event(sync_ev)
        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.severity, Severity.LOW)
        self.assertIsNone(alert)


if __name__ == "__main__":
    unittest.main(verbosity=2)
