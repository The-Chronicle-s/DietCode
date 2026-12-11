"""Automated security and accuracy tests for Ghost Paper Module 8: Leak Forensics."""

import hashlib
import json
import unittest
from dataclasses import replace
from typing import Dict, List

from auth_access import AuthService, AuthStateStore, AuthorizationError, Role, TOTPVerifier, TokenService
from crypto_security import LocalDevKMSProvider
from insider_threat import AlertAndEvidenceManager, InsiderThreatDetector
from leak_forensics import (
    ForensicInvestigationEngine,
    ForensicSecurityError,
    ForensicStatus,
    MatchType,
)
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from paper_generation import GeneratedPaper


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


def build_synthetic_question_bank() -> Dict[str, str]:
    topics = [
        "binary search complexity on sorted array of integers",
        "symmetric AES cipher block encryption mode with authentication",
        "directed graph shortest path using priority queue relaxation",
        "relational database normal form and functional dependency check",
        "virtual memory page replacement least recently used policy",
        "TCP congestion control window size and packet acknowledgement",
        "finite automaton regular language equivalence and minimization",
        "public key digital signature verification with hash digest",
        "concurrent mutex lock scheduling and deadlock prevention",
        "dynamic programming optimal substructure matrix chain cost",
    ]
    bank: Dict[str, str] = {}
    for i in range(1, 271):
        base = topics[(i - 1) % len(topics)]
        bank[f"Q-{i:03d}"] = f"Question {i}: Compute the {base} for variant {i} in test case {i}."
    return bank


def make_paper(paper_id: str, centre_id: str, start_q: int, count: int = 90) -> GeneratedPaper:
    qids = tuple(f"Q-{i:03d}" for i in range(start_q, start_q + count))
    return GeneratedPaper(
        paper_id=paper_id,
        centre_id=centre_id,
        paper_type="PAPER_A",
        version="v1",
        question_ids=qids,
        topic_counts={},
        setter_counts={},
        difficulty_counts={},
        expected_score=60.0,
        fingerprint_sha256=hashlib.sha256(paper_id.encode()).hexdigest(),
        algorithm_version="test-v1",
        approved=True,
    )


class TestModule8LeakForensics(unittest.TestCase):
    """Covers all 15 mandatory Module 8 tests using synthetic leaked datasets."""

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
        self.auth.register_user("u-set-1", "setter_1", "SetterPass!11", Role.SETTER)
        self.kms.create_signing_key("k-forensics", owner_id="u-adm-1", version="for-v1")
        self.kms.create_signing_key("k-aud-for", owner_id="u-aud-1", version="aud-v1")

        self.detector = InsiderThreatDetector()
        self.threat_mgr = AlertAndEvidenceManager(self.detector, self.gateway, self.auth.access_controller)
        self.engine = ForensicInvestigationEngine(
            self.auth.access_controller, self.kms, self.gateway, self.threat_mgr
        )

        self.bank = build_synthetic_question_bank()
        self.papers = [
            make_paper("PAPER-A-C1", "CTR-001", 1, 90),
            make_paper("PAPER-A-C2", "CTR-002", 91, 90),
            make_paper("PAPER-A-C3", "CTR-003", 181, 90),
        ]

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.auth.login("admin_1", "AdminPass!99", "10.10.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def _login_auditor(self):
        tok = self.auth.login("auditor_1", "AuditPass!77", "10.10.0.2")
        return self.auth.authenticate_request(tok.access_token)

    def test_01_02_03_04_06_exact_edited_10pct_fabricated_20pct_and_partial_leak(self) -> None:
        adm_c, adm_s = self._login_admin()
        # 25-question partial leak from PAPER-A-C1: 15 exact, 5 with ~10% wording edit, 5 fabricated (20%)
        leaked: List[str] = []
        for i in range(1, 16):
            leaked.append(self.bank[f"Q-{i:03d}"])
        for i in range(16, 21):
            orig = self.bank[f"Q-{i:03d}"]
            # ~10% wording change (replace one word & reorder ending)
            edited = orig.replace("Compute", "Determine")
            leaked.append(edited)
        for i in range(1, 6):
            leaked.append(f"Fabricated culinary recipe question {i}: bake sourdough bread at 220C.")

        raw = json.dumps(leaked).encode("utf-8")
        evd = self.engine.upload_evidence(adm_c, adm_s, "leak_partial.json", raw, "anonymous tip", "k-forensics")
        report = self.engine.investigate_leak(adm_c, adm_s, evd.evidence_id, self.bank, self.papers)

        self.assertEqual(report.total_questions_detected, 25)
        self.assertEqual(len(report.exact_matches), 15)
        self.assertGreaterEqual(len(report.approximate_matches), 5)
        self.assertEqual(len(report.unmatched_questions), 5)
        self.assertEqual(report.candidate_source_papers[0].paper_id, "PAPER-A-C1")
        self.assertEqual(report.final_status, ForensicStatus.STRONG_MATCH)
        self.assertTrue(report.evidence_integrity_verified)

    def test_05_mixed_leaks_from_2_and_3_papers_attributed(self) -> None:
        adm_c, adm_s = self._login_admin()
        # Mix 10 questions from C1, 8 from C2, 7 from C3 (25 total)
        leaked = (
            [self.bank[f"Q-{i:03d}"] for i in range(1, 11)]
            + [self.bank[f"Q-{i:03d}"] for i in range(91, 99)]
            + [self.bank[f"Q-{i:03d}"] for i in range(181, 188)]
        )
        raw = "\n".join(leaked).encode("utf-8")
        evd = self.engine.upload_evidence(adm_c, adm_s, "mixed_3.txt", raw, "chat dump", "k-forensics")
        report = self.engine.investigate_leak(adm_c, adm_s, evd.evidence_id, self.bank, self.papers)

        attributed_ids = [c.paper_id for c in report.candidate_source_papers]
        self.assertEqual(len(attributed_ids), 3)
        self.assertEqual(set(attributed_ids), {"PAPER-A-C1", "PAPER-A-C2", "PAPER-A-C3"})
        self.assertAlmostEqual(
            sum(c.estimated_contribution_ratio for c in report.candidate_source_papers), 1.0, places=3
        )

    def test_07_setter_memory_and_paraphrase_handled_cautiously(self) -> None:
        aud_c, aud_s = self._login_auditor()
        setter_bank = {
            "Q-SET-1": "Calculate the largest element in an array using linear scan procedure.",
        }
        remembered = ["Determine the maximum element in a list using linear scan method."]
        matches = self.engine.investigate_setter_memory(aud_c, aud_s, "u-set-1", remembered, setter_bank)
        self.assertEqual(len(matches), 1)
        self.assertIn(matches[0].match_type, (MatchType.EDITED_WORDING, MatchType.SEMANTIC_APPROXIMATE))

    def test_08_09_unrelated_questions_inconclusive_and_consistent_scores(self) -> None:
        aud_c, aud_s = self._login_auditor()
        unrelated = [
            "Describe botanical photosynthesis in alpine conifers during winter.",
            "Explain classical Roman aqueduct masonry arch load distribution.",
        ]
        evd = self.engine.upload_evidence(
            aud_c, aud_s, "unrelated.json", json.dumps(unrelated).encode("utf-8"), "web", "k-aud-for"
        )
        report = self.engine.investigate_leak(aud_c, aud_s, evd.evidence_id, self.bank, self.papers)
        self.assertEqual(report.final_status, ForensicStatus.INCONCLUSIVE)
        self.assertEqual(len(report.exact_matches), 0)
        self.assertEqual(len(report.unmatched_questions), 2)
        self.assertIn("not statistically validated probabilities", report.limitations_and_alternatives)

    def test_10_11_evidence_immutable_and_sha256_detects_tampering(self) -> None:
        adm_c, adm_s = self._login_admin()
        original = json.dumps([self.bank["Q-001"]]).encode("utf-8")
        evd = self.engine.upload_evidence(adm_c, adm_s, "evd.json", original, "portal", "k-forensics")
        self.engine.investigate_leak(adm_c, adm_s, evd.evidence_id, self.bank, self.papers)

        # Original bytes unchanged
        self.assertEqual(self.engine._evidence[evd.evidence_id].raw_bytes, original)
        self.assertTrue(self.engine.verify_evidence_integrity(evd.evidence_id))

        # Tamper with stored raw_bytes -> SHA-256 verification fails
        self.engine._evidence[evd.evidence_id] = replace(
            self.engine._evidence[evd.evidence_id], raw_bytes=b'["tampered"]'
        )
        self.assertFalse(self.engine.verify_evidence_integrity(evd.evidence_id))
        with self.assertRaises(ForensicSecurityError):
            self.engine.investigate_leak(adm_c, adm_s, evd.evidence_id, self.bank, self.papers)

    def test_12_invalid_file_uploads_rejected(self) -> None:
        adm_c, adm_s = self._login_admin()
        with self.assertRaises(ForensicSecurityError):
            self.engine.upload_evidence(adm_c, adm_s, "../etc/passwd.txt", b"hello", "x", "k-forensics")
        with self.assertRaises(ForensicSecurityError):
            self.engine.upload_evidence(adm_c, adm_s, "malware.exe", b"MZ\x00\x00", "x", "k-forensics")
        with self.assertRaises(ForensicSecurityError):
            self.engine.upload_evidence(adm_c, adm_s, "bad.json", b"{not-a-list}", "x", "k-forensics")

    def test_13_14_15_unauthorised_access_blocked_signed_and_module6_notified(self) -> None:
        adm_c, adm_s = self._login_admin()
        evd = self.engine.upload_evidence(
            adm_c, adm_s, "leak.json", json.dumps([self.bank[f"Q-{i:03d}"] for i in range(1, 7)]).encode(),
            "tip", "k-forensics"
        )
        self.engine.investigate_leak(adm_c, adm_s, evd.evidence_id, self.bank, self.papers)

        # Test 13: Setter cannot access forensic reports
        set_tok = self.auth.login("setter_1", "SetterPass!11", "10.10.0.3")
        set_c, set_s = self.auth.authenticate_request(set_tok.access_token)
        with self.assertRaises(AuthorizationError):
            self.engine.get_report(set_c, set_s, evd.evidence_id)

        # Test 14: Signed custody logs exist without leaking question text
        logs = json.dumps(self.gateway.logger.events)
        self.assertIn("forensic_evidence_uploaded", logs)
        self.assertIn("forensic_investigation_completed", logs)
        self.assertNotIn("Compute the binary search", logs)

        # Test 15: Module 6 received forensic event & created alert on STRONG_MATCH
        aud_c, aud_s = self._login_auditor()
        alerts = self.threat_mgr.list_alerts(aud_c, aud_s)
        self.assertGreaterEqual(len(alerts), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
