"""Comprehensive tests for Three-Portal Integration, Dispatch, CBT, Red-Team & Leak Intel."""

import base64
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from auth_access import AuthService, AuthStateStore, AuthorizationError, Role, TOTPVerifier, TokenService
from crypto_security import LocalDevKMSProvider
from leak_forensics import LeakIntelligenceService
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from secure_workflow import (
    BalancedPaperGenerator,
    CentreDispatchService,
    DispatchError,
    ExamCentreServerService,
    MerkleCommitmentTree,
    RedTeamSimulatorService,
    SplitQuestionVault,
    StudentCBTSessionService,
    TrusteeSeedCeremony,
    generate_demo_biology_dataset,
)
from security_monitoring import GhostCommandEngine, TamperEvidentAuditStore


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestThreePortalsIntegration(unittest.TestCase):
    """Tests Dispatch, X25519, 154B token, Centre RAM Server, Student CBT, Red-Team & Leak Intel."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.demo_dataset = generate_demo_biology_dataset()

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.gateway = SecurityGateway(
            config=SecurityConfig(default_rate_limit=RateLimitRule(max_requests=500, window_seconds=60))
        )
        self.auth = AuthService(self.gateway, AuthStateStore(), TokenService(SYNTHETIC_SIGNING_KEY))
        self.kms = LocalDevKMSProvider(gateway=self.gateway)

        self.adm_sec = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_sec)
        self.kms.create_signing_key("k-gen", owner_id="u-adm-1", version="gen-v1")
        self.kms.create_signing_key("k-cmd", owner_id="u-adm-1", version="cmd-v1")

        self.tr_secrets = {}
        for idx in range(1, 6):
            sec = TOTPVerifier.generate_secret()
            uid = f"u-tr-{idx}"
            self.tr_secrets[uid] = sec
            self.auth.register_user(uid, f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)
            self.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")

        self.audit_store = TamperEvidentAuditStore(
            os.path.join(self.tmpdir.name, "portal_audit.db"), self.kms, "k-cmd", "u-adm-1"
        )
        self.command = GhostCommandEngine(self.audit_store, self.auth.access_controller, self.gateway)
        self.vault = SplitQuestionVault(self.kms, version="v1")
        self.vault.ingest_and_encrypt([dict(r) for r in self.demo_dataset], enforce_standard_3000=True)

        # Complete 3-of-5 seed ceremony
        self.ceremony = TrusteeSeedCeremony(self.auth.access_controller, self.gateway)
        adm_c, adm_s = self._login_admin()
        for idx in (1, 2, 3):
            tc, ts = self._login_trustee(idx)
            s_hex = f"{idx:02x}" * 16
            comm = TrusteeSeedCeremony.compute_commitment(self.ceremony.session_id, self.ceremony.session_nonce, f"u-tr-{idx}", s_hex)
            self.ceremony.submit_commitment(tc, ts, comm, f"c-{idx}")
            self.ceremony.reveal_secret(tc, ts, s_hex, f"r-{idx}")
        self.ceremony.finalize_and_lock(adm_c, adm_s)

        self.generator = BalancedPaperGenerator()
        self.papers, _, self.perms = self.generator.generate_papers(
            self.vault.get_blind_selection_index(),
            self.ceremony.get_locked_seed(),
            self.ceremony.session_id,
            centre_count=10,
        )
        self.tree = MerkleCommitmentTree(self.papers)
        self.tree.sign_and_audit_root(self.kms, "k-gen", "u-adm-1", self.command, self.ceremony.session_id)

        self.dispatch = CentreDispatchService(self.kms, self.auth.access_controller, self.command)
        self.centre_srv = ExamCentreServerService(self.dispatch, self.kms, "k-gen", self.command)
        self.student_cbt = StudentCBTSessionService(self.centre_srv, self.command)
        self.red_team = RedTeamSimulatorService(self.dispatch, self.centre_srv, self.command)

    def tearDown(self) -> None:
        self.audit_store.close()
        self.tmpdir.cleanup()

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_sec)
        tok = self.auth.login("admin_1", "AdminPass!99", "127.0.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def _login_trustee(self, idx: int):
        code = TOTPVerifier.generate_code(self.tr_secrets[f"u-tr-{idx}"])
        tok = self.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", "127.0.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def test_01_dispatch_online_shamir_offline_x25519_154b_token_and_rejections(self) -> None:
        past_t = datetime.now(timezone.utc) - timedelta(seconds=10)
        bundles = self.dispatch.dispatch_all(
            self.papers, self.tree, self.vault, self.perms, "k-gen", "u-adm-1", 3, past_t
        )
        self.assertEqual(len(bundles), 10)
        online = [b for b in bundles if not b.is_offline]
        offline = [b for b in bundles if b.is_offline]
        self.assertEqual(len(online), 8)
        self.assertEqual(len(offline), 2)
        self.assertFalse(offline[0].ml_kem_768_supported)
        self.assertEqual(len(offline[0].offline_token_bytes), 154)

        # Online Shamir unlock + Merkle verification
        self.assertTrue(self.centre_srv.verify_centre_merkle("CTR-001", self.tree).verified)
        b1 = self.dispatch.get_bundle("CTR-001")
        ram1 = self.centre_srv.unlock_online_shamir(
            "CTR-001",
            [(s.share_index, s.share_bytes_b64) for s in b1.shamir_shards[:3]],
            "u-adm-1",
        )
        self.assertEqual(len(ram1.decrypted_paper["questions"]), 90)

        # Offline X25519 + 154B token unlock, wrong-centre, expired, and replay rejections
        off0, off1 = offline[0], offline[1]
        # Wrong-centre token rejected
        with self.assertRaises(DispatchError):
            self.centre_srv.unlock_offline_token(off1.centre_id, off0.offline_token_bytes, "u-adm-1")
        # Expired token rejected
        with self.assertRaises(DispatchError):
            self.centre_srv.unlock_offline_token(
                off0.centre_id, off0.offline_token_bytes, "u-adm-1", now_utc=datetime.now(timezone.utc) + timedelta(hours=10)
            )
        # Valid offline unlock succeeds, then replay rejected
        ram_off = self.centre_srv.unlock_offline_token(off0.centre_id, off0.offline_token_bytes, "u-adm-1")
        self.assertTrue(ram_off.student_dispatch_enabled)
        with self.assertRaises(DispatchError):
            self.centre_srv.unlock_offline_token(off0.centre_id, off0.offline_token_bytes, "u-adm-1")

    def test_02_student_cbt_streaming_watermark_violations_and_wipe(self) -> None:
        past_t = datetime.now(timezone.utc) - timedelta(seconds=10)
        self.dispatch.dispatch_all(self.papers, self.tree, self.vault, self.perms, "k-gen", "u-adm-1", 3, past_t)
        b1 = self.dispatch.get_bundle("CTR-001")
        self.centre_srv.unlock_online_shamir("CTR-001", [(s.share_index, s.share_bytes_b64) for s in b1.shamir_shards[:3]], "u-adm-1")

        csess = self.student_cbt.start_session("CTR-001", "SEAT-42")
        q0 = self.student_cbt.get_single_question(csess.exam_session_id, 0)
        self.assertNotIn("questions", q0)  # Never sends full paper
        self.assertNotIn("correct_option", q0)
        self.assertIn("CTR-001 | SEAT-42 |", q0["watermark"])

        self.student_cbt.submit_answer(csess.exam_session_id, 0, "B")
        self.student_cbt.log_violation(csess.exam_session_id, "tab_blur")
        end_res = self.student_cbt.end_exam_and_wipe(csess.exam_session_id)
        self.assertTrue(end_res["terminated"])
        with self.assertRaises(DispatchError):
            self.student_cbt.get_single_question(csess.exam_session_id, 0)

    def test_03_all_four_red_team_attacks_and_leak_intelligence(self) -> None:
        past_t = datetime.now(timezone.utc) - timedelta(seconds=10)
        self.dispatch.dispatch_all(self.papers, self.tree, self.vault, self.perms, "k-gen", "u-adm-1", 3, past_t)
        papers_map = {p.centre_id: p for p in self.papers}

        for aid, expected_outcome in (
            ("premature_unlock", "BLOCKED"),
            ("insider_paper_swap", "DETECTED"),
            ("offline_token_replay", "BLOCKED"),
            ("corrupt_shamir_shard", "BLOCKED & RECOVERED"),
        ):
            res = self.red_team.run_attack(aid, "u-adm-1", self.tree, papers_map)
            self.assertEqual(res.outcome, expected_outcome)

        # Leak Intelligence TF-IDF + Bayesian + Set-Cover attribution
        qbank = {r["question_id"]: r["question_text"] for r in self.demo_dataset}
        leaked_from_c1 = [qbank[qid] for qid in self.papers[0].question_ids[:8]]
        intel = LeakIntelligenceService().analyze(leaked_from_c1, qbank, self.papers)
        self.assertEqual(intel.top_candidates[0].centre_id, "CTR-001")
        self.assertIn("CTR-001", intel.greedy_collusion_cover)
        self.assertTrue(self.command.verify_audit().chain_valid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
