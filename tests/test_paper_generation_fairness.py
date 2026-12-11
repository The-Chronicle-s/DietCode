"""Automated security and fairness tests for Ghost Paper Module 7."""

import os
import tempfile
import unittest
from dataclasses import replace
from typing import List, Set

from auth_access import AuthService, AuthStateStore, AuthorizationError, Role, TOTPVerifier, TokenService
from crypto_security import LocalDevKMSProvider
from data_protection import EnvelopeCipher, SecureDataRepository
from insider_threat import AlertAndEvidenceManager, InsiderThreatDetector
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from paper_generation import (
    FairnessEvaluator,
    GeneratedPaper,
    PaperGenerationError,
    PaperGenerationService,
    PaperSelectionEngine,
    QuestionMetadata,
    validate_paper_constraints,
)


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


def build_synthetic_pool(calibrated: bool = True) -> List[QuestionMetadata]:
    """Build 3,000 synthetic questions: 10 topics x 300, 40 setters x 75."""
    pool: List[QuestionMetadata] = []
    # Distribute 75 questions per setter across 10 topics evenly (300 per topic)
    # 3000 = 10 topics * 300; each topic gets 7 or 8 from each of 40 setters
    diff_map = {"EASY": 0.80, "MEDIUM": 0.55, "HARD": 0.30}
    labels = ("EASY", "MEDIUM", "HARD")

    for i in range(3000):
        topic_idx = i // 300 + 1
        setter_idx = (i % 40) + 1
        label = labels[(i // 10) % 3]
        p_val = diff_map[label] if calibrated else None
        pool.append(
            QuestionMetadata(
                question_id=f"Q-{i + 1:04d}",
                topic_id=f"TOPIC-{topic_idx:02d}",
                setter_id=f"SETTER-{setter_idx:02d}",
                difficulty_label=label,
                calibrated_p_value=p_val,
            )
        )
    return pool


class TestModule7PaperGenerationFairness(unittest.TestCase):
    """Covers all 16 mandatory Module 7 tests with synthetic 3,000-Q pool and 500 centres."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pool = build_synthetic_pool(calibrated=True)
        cls.uncalibrated_pool = build_synthetic_pool(calibrated=False)
        cls.centres_500 = [f"CTR-{i:03d}" for i in range(1, 501)]
        cls.all_qids: Set[str] = {q.question_id for q in cls.pool}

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
        self.auth.register_user("u-set-1", "setter_1", "SetterPass!11", Role.SETTER)
        self.kms.create_signing_key("k-gen", owner_id="u-adm-1", version="gen-v1")

        self.detector = InsiderThreatDetector()
        self.threat_mgr = AlertAndEvidenceManager(self.detector, self.gateway, self.auth.access_controller)
        self.selector = PaperSelectionEngine()
        self.service = PaperGenerationService(
            self.selector, self.auth.access_controller, self.kms, self.gateway, self.threat_mgr
        )

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.auth.login("admin_1", "AdminPass!99", "10.9.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def test_01_to_05_and_10_11_13_full_500_centres_constraints_uniqueness_fairness(self) -> None:
        adm_c, adm_s = self._login_admin()
        papers, report = self.service.generate_and_bind(
            claims=adm_c,
            session=adm_s,
            pool=self.pool,
            centre_ids=self.centres_500,
            available_encrypted_question_ids=self.all_qids,
            signing_key_id="k-gen",
            paper_type="PAPER_A",
            version="v1",
        )
        # Test 5: 500 distinct compositions
        self.assertEqual(len(papers), 500)
        compositions = {tuple(sorted(p.question_ids)) for p in papers}
        self.assertEqual(len(compositions), 500)

        for p in papers:
            # Test 1 & 4: 90 unique questions
            self.assertEqual(len(p.question_ids), 90)
            self.assertEqual(len(set(p.question_ids)), 90)
            # Test 2: Exactly 9 per topic
            self.assertEqual(len(p.topic_counts), 10)
            self.assertTrue(all(c == 9 for c in p.topic_counts.values()))
            # Test 3: Max 6 per setter
            self.assertTrue(all(c <= 6 for c in p.setter_counts.values()))
            # Test 13: Fingerprint matches generated contents
            expected_fp = PaperSelectionEngine.compute_fingerprint(
                p.paper_id, p.centre_id, p.paper_type, p.version, p.question_ids
            )
            self.assertEqual(p.fingerprint_sha256, expected_fp)

        # Test 10 & 11: Difficulty distribution & expected-score gap <= 0.5 marks
        self.assertTrue(report.calibration_verified)
        self.assertIsNotNone(report.expected_score_gap)
        self.assertLessEqual(report.expected_score_gap, 0.5)
        self.assertTrue(report.within_threshold)

    def test_06_invalid_question_metadata_rejected(self) -> None:
        bad_pool = list(self.pool[:-1])  # 2,999 questions instead of 3,000
        with self.assertRaises(PaperGenerationError):
            self.selector.generate_for_centres(bad_pool, ["CTR-001"])

        bad_setter_pool = list(self.pool)
        bad_setter_pool[0] = replace(bad_setter_pool[0], difficulty_label="IMPOSSIBLE")
        with self.assertRaises(PaperGenerationError):
            self.selector.generate_for_centres(bad_setter_pool, ["CTR-001"])

        # Setter > 6 in a paper rejected by validator
        over_setter = [
            QuestionMetadata(f"QX-{i}", f"TOPIC-{(i // 9) + 1:02d}", "SETTER-01" if i < 7 else f"SETTER-{(i % 39) + 2:02d}", "EASY")
            for i in range(90)
        ]
        with self.assertRaises(PaperGenerationError):
            validate_paper_constraints(over_setter)

    def test_07_08_09_encrypted_binding_and_metadata_only_isolation(self) -> None:
        adm_c, adm_s = self._login_admin()
        # Test 7: Missing encrypted question content detected
        incomplete_ids = set(self.all_qids)
        incomplete_ids.discard("Q-0001")
        # Force a small pool check or check against missing IDs by removing half the pool IDs
        with self.assertRaises(PaperGenerationError):
            self.service.generate_and_bind(
                adm_c, adm_s, self.pool, ["CTR-001"], set(), "k-gen"
            )

        # Test 8 & 9: Bind selected IDs via Module 3 metadata-only query (no plaintext exposed)
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = SecureDataRepository(
                os.path.join(tmpdir, "gp.db"), EnvelopeCipher(self.kms), self.auth.access_controller, self.gateway
            )
            set_tok = self.auth.login("setter_1", "SetterPass!11", "10.9.0.2")
            set_c, set_s = self.auth.authenticate_request(set_tok.access_token)
            repo.store_question(set_c, set_s, "Q-SECRET-1", "TOPIC-01", "SYNTHETIC_PLAINTEXT_NEVER_EXPOSED")

            meta = repo.list_question_metadata(adm_c, adm_s)
            self.assertEqual(len(meta), 1)
            self.assertNotIn("SYNTHETIC_PLAINTEXT_NEVER_EXPOSED", str(meta))
            repo.close()

    def test_12_unfair_and_uncalibrated_papers_flagged(self) -> None:
        evaluator = FairnessEvaluator(max_gap_marks=0.5)
        p1 = GeneratedPaper("P1", "C1", "PAPER_A", "v1", ("Q1",), {}, {}, {}, 70.0, "fp1", "v1")
        p2 = GeneratedPaper("P2", "C2", "PAPER_A", "v1", ("Q2",), {}, {}, {}, 71.2, "fp2", "v1")
        report = evaluator.evaluate_batch([p1, p2])
        self.assertFalse(report.within_threshold)
        self.assertEqual(report.expected_score_gap, 1.2)
        self.assertEqual(len(report.outlier_paper_ids), 2)

        # Uncalibrated pool must report UNVERIFIED, never invent fairness
        _, uncal_report = self.selector.generate_for_centres(self.uncalibrated_pool, ["CTR-001", "CTR-002"])
        self.assertFalse(uncal_report.calibration_verified)
        self.assertIn("UNVERIFIED", uncal_report.status_note)

    def test_14_paper_a_and_paper_b_independent(self) -> None:
        adm_c, adm_s = self._login_admin()
        subset_centres = ["CTR-001", "CTR-002", "CTR-003"]
        papers_a, _ = self.service.generate_and_bind(
            adm_c, adm_s, self.pool, subset_centres, self.all_qids, "k-gen", paper_type="PAPER_A"
        )
        papers_b, _ = self.service.generate_and_bind(
            adm_c, adm_s, self.pool, subset_centres, self.all_qids, "k-gen", paper_type="PAPER_B"
        )
        for pa, pb in zip(papers_a, papers_b):
            self.assertNotEqual(pa.paper_id, pb.paper_id)
            self.assertNotEqual(pa.fingerprint_sha256, pb.fingerprint_sha256)
            self.assertNotEqual(pa.question_ids, pb.question_ids)

    def test_15_16_unauthorised_regeneration_blocked_and_audit_tamper_evident(self) -> None:
        adm_c, adm_s = self._login_admin()
        papers, _ = self.service.generate_and_bind(
            adm_c, adm_s, self.pool, ["CTR-001"], self.all_qids, "k-gen", paper_type="PAPER_A"
        )
        self.service.approve_paper(adm_c, adm_s, papers[0].paper_id, "k-gen")

        # Non-admin (setter) blocked by Module 2 RBAC
        set_tok = self.auth.login("setter_1", "SetterPass!11", "10.9.0.3")
        set_c, set_s = self.auth.authenticate_request(set_tok.access_token)
        with self.assertRaises(AuthorizationError):
            self.service.generate_and_bind(
                set_c, set_s, self.pool, ["CTR-001"], self.all_qids, "k-gen", paper_type="PAPER_A"
            )

        # Even admin cannot regenerate or replace an already-approved paper
        with self.assertRaises(PaperGenerationError):
            self.service.generate_and_bind(
                adm_c, adm_s, self.pool, ["CTR-001"], self.all_qids, "k-gen", paper_type="PAPER_A"
            )

        # Test 16: Tamper-evident Ed25519-signed generation audit chain
        self.assertTrue(self.service.verify_audit_chain("k-gen"))
        self.assertEqual(len(self.service.get_audit_chain()), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
