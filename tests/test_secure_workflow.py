"""Automated tests for Ghost Paper Two-Stage Secure Examination Workflow."""

import hashlib
import http.client
import json
import threading
import unittest
from dataclasses import replace

from api import start_api_server
from auth_access import AuthService, AuthStateStore, AuthorizationError, Role, TOTPVerifier, TokenService
from crypto_security import CryptoSecurityError, LocalDevKMSProvider
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from secure_workflow import (
    BalancedGenerationError,
    BalancedPaperGenerator,
    MerkleCommitmentTree,
    OptionPermutator,
    PaperApprovalGate,
    SeedCeremonyError,
    SplitQuestionVault,
    SplitVaultError,
    TrusteeSeedCeremony,
    generate_demo_biology_dataset,
)
from security_monitoring import GhostCommandEngine, TamperEvidentAuditStore
import tempfile
import os


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestTwoStageSecureWorkflow(unittest.TestCase):
    """Covers all 24 automated requirements in Section 9."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.demo_dataset = generate_demo_biology_dataset()

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.gateway = SecurityGateway(
            config=SecurityConfig(default_rate_limit=RateLimitRule(max_requests=500, window_seconds=60))
        )
        self.auth_store = AuthStateStore()
        self.auth = AuthService(self.gateway, self.auth_store, TokenService(SYNTHETIC_SIGNING_KEY))
        self.kms = LocalDevKMSProvider(gateway=self.gateway)

        self.adm_sec = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_sec)
        self.auth.register_user("u-set-1", "setter_1", "SetterPass!11", Role.SETTER)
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
            os.path.join(self.tmpdir.name, "wf_audit.db"), self.kms, "k-cmd", "u-adm-1"
        )
        self.command = GhostCommandEngine(self.audit_store, self.auth.access_controller, self.gateway)
        self.vault = SplitQuestionVault(self.kms, version="v1")

    def tearDown(self) -> None:
        self.audit_store.close()
        self.tmpdir.cleanup()

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_sec)
        tok = self.auth.login("admin_1", "AdminPass!99", "127.0.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def _login_trustee(self, idx: int):
        uid = f"u-tr-{idx}"
        code = TOTPVerifier.generate_code(self.tr_secrets[uid])
        tok = self.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", "127.0.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def test_01_dataset_validation_rejects_invalid_inputs(self) -> None:
        # Duplicate question IDs
        dup = [dict(r) for r in self.demo_dataset]
        dup[1]["question_id"] = dup[0]["question_id"]
        with self.assertRaises(SplitVaultError):
            self.vault.ingest_and_encrypt(dup, enforce_standard_3000=True)

        # Missing option
        miss = [dict(r) for r in self.demo_dataset]
        miss[0]["option_C"] = ""
        with self.assertRaises(SplitVaultError):
            self.vault.ingest_and_encrypt(miss, enforce_standard_3000=True)

        # Invalid difficulty
        bad_diff = [dict(r) for r in self.demo_dataset]
        bad_diff[0]["difficulty"] = 6
        with self.assertRaises(SplitVaultError):
            self.vault.ingest_and_encrypt(bad_diff, enforce_standard_3000=True)

        # Incorrect setter distribution
        bad_setter = [dict(r) for r in self.demo_dataset]
        bad_setter[0]["setter_id"] = "SETTER-02"
        with self.assertRaises(SplitVaultError):
            self.vault.ingest_and_encrypt(bad_setter, enforce_standard_3000=True)

    def test_02_split_vault_aes_gcm_tamper_and_metadata_isolation(self) -> None:
        records = [dict(r) for r in self.demo_dataset]
        summary = self.vault.ingest_and_encrypt(records, enforce_standard_3000=True)
        self.assertEqual(records, [])  # Best-effort cleanup cleared parsed list
        self.assertEqual(summary.total_questions, 3000)
        self.assertEqual(len(summary.vault_fingerprint), 64)

        # Metadata-only index contains zero plaintext fields
        blind_index = self.vault.get_blind_selection_index()
        self.assertEqual(len(blind_index), 3000)
        self.assertFalse(hasattr(blind_index[0], "question_text"))
        self.assertFalse(hasattr(blind_index[0], "correct_option"))

        # Authorized decryption works
        dec = self.vault.decrypt_question_authorized("BIO-0001")
        self.assertIn("question_text", dec)

        # Ciphertext tampering detected by AES-256-GCM
        enc_rec = self.vault.get_encrypted_record_for_test("BIO-0001")
        self.vault.replace_encrypted_record_for_test(
            "BIO-0001", replace(enc_rec, ciphertext_b64="AAAA" + enc_rec.ciphertext_b64[4:])
        )
        with self.assertRaises(CryptoSecurityError):
            self.vault.decrypt_question_authorized("BIO-0001")

    def test_03_seed_ceremony_balanced_500_papers_merkle_and_export_gate(self) -> None:
        self.vault.ingest_and_encrypt([dict(r) for r in self.demo_dataset], enforce_standard_3000=True)

        ceremony = TrusteeSeedCeremony(self.auth.access_controller, self.gateway)
        adm_c, adm_s = self._login_admin()

        # Cannot lock with < 3 reveals
        with self.assertRaises(SeedCeremonyError):
            ceremony.finalize_and_lock(adm_c, adm_s)

        t1_c, t1_s = self._login_trustee(1)
        t2_c, t2_s = self._login_trustee(2)
        t3_c, t3_s = self._login_trustee(3)

        s1 = "aa" * 16
        s2 = "bb" * 16
        s3 = "cc" * 16
        c1 = TrusteeSeedCeremony.compute_commitment(ceremony.session_id, ceremony.session_nonce, "u-tr-1", s1)
        c2 = TrusteeSeedCeremony.compute_commitment(ceremony.session_id, ceremony.session_nonce, "u-tr-2", s2)
        c3 = TrusteeSeedCeremony.compute_commitment(ceremony.session_id, ceremony.session_nonce, "u-tr-3", s3)

        ceremony.submit_commitment(t1_c, t1_s, c1, "nc1")
        # Duplicate commitment rejected
        with self.assertRaises(SeedCeremonyError):
            ceremony.submit_commitment(t1_c, t1_s, c1, "nc1-dup")

        ceremony.submit_commitment(t2_c, t2_s, c2, "nc2")
        ceremony.submit_commitment(t3_c, t3_s, c3, "nc3")

        # Invalid reveal rejected
        with self.assertRaises(SeedCeremonyError):
            ceremony.reveal_secret(t1_c, t1_s, "ff" * 16, "nr1-bad")

        ceremony.reveal_secret(t1_c, t1_s, s1, "nr1")
        ceremony.reveal_secret(t2_c, t2_s, s2, "nr2")
        ceremony.reveal_secret(t3_c, t3_s, s3, "nr3")
        ceremony.finalize_and_lock(adm_c, adm_s)
        seed = ceremony.get_locked_seed()

        # Generate 500 unique balanced papers from BlindSelectionIndex ONLY
        generator = BalancedPaperGenerator()
        papers, report, perms = generator.generate_papers(
            blind_index=self.vault.get_blind_selection_index(),
            derived_seed=seed,
            session_id=ceremony.session_id,
            centre_count=500,
        )
        self.assertEqual(len(papers), 500)
        self.assertEqual(report.unique_paper_count, 500)
        self.assertEqual(report.average_difficulty, 3.0)

        for p in papers:
            self.assertEqual(len(p.question_ids), 90)
            self.assertEqual(len(set(p.question_ids)), 90)
            self.assertEqual(p.total_marks, 90)
            self.assertEqual(p.average_difficulty, 3.0)
            self.assertTrue(all(c == 9 for c in p.topic_counts.values()))
            self.assertTrue(all(c <= 6 for c in p.setter_counts.values()))
            self.assertEqual(p.difficulty_counts, {1: 10, 2: 20, 3: 30, 4: 20, 5: 10})

        # Option permutation preserves correct_option mapping
        sample_q = self.vault.decrypt_question_authorized(papers[0].question_ids[0])
        perm = perms["CTR-001"][papers[0].question_ids[0]]
        permuted = OptionPermutator.apply_permutation_to_question(sample_q, perm)
        orig_ans_text = sample_q[f"option_{sample_q['correct_option']}"]
        new_ans_text = permuted[f"option_{permuted['correct_option']}"]
        self.assertEqual(orig_ans_text, new_ans_text)

        # Merkle Tree Commitment, Proof Verification, and Insider Tamper Detection
        tree = MerkleCommitmentTree(papers)
        tree.sign_and_audit_root(self.kms, "k-gen", "u-adm-1", self.command, ceremony.session_id)
        self.assertTrue(tree.verify_centre("CTR-001").verified)
        tamper = tree.simulate_insider_tamper("CTR-001")
        self.assertFalse(tamper.verified)
        self.assertEqual(tamper.status_label, "HASH MISMATCH")
        # Original paper still verifies cleanly
        self.assertTrue(tree.verify_centre("CTR-001").verified)

        # 3-of-5 Approval Gate for Export
        gate = PaperApprovalGate(self.auth.access_controller, self.kms, self.gateway)
        # Unauthorized export (<3 approvals) blocked
        with self.assertRaises(AuthorizationError):
            gate.decrypt_approved_paper(adm_c, adm_s, papers[0], tree.root_hex, self.vault, perms["CTR-001"])

        gate.submit_approval(t1_c, t1_s, "CTR-001", papers[0].paper_id, tree.root_hex, "k-tr-1", "ea1")
        with self.assertRaises(AuthorizationError):
            gate.submit_approval(t1_c, t1_s, "CTR-001", papers[0].paper_id, tree.root_hex, "k-tr-1", "ea1-dup")
        gate.submit_approval(t2_c, t2_s, "CTR-001", papers[0].paper_id, tree.root_hex, "k-tr-2", "ea2")
        gate.submit_approval(t3_c, t3_s, "CTR-001", papers[0].paper_id, tree.root_hex, "k-tr-3", "ea3")

        decrypted = gate.decrypt_approved_paper(adm_c, adm_s, papers[0], tree.root_hex, self.vault, perms["CTR-001"])
        self.assertEqual(len(decrypted["questions"]), 90)
        self.assertEqual(decrypted["total_marks"], 90)

    def test_04_http_api_workflow_integration(self) -> None:
        server, runtime = start_api_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def req(method: str, path: str, body=None, token=None):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=15)
                hdrs = {"Host": "127.0.0.1", "Content-Type": "application/json"}
                if token:
                    hdrs["Authorization"] = f"Bearer {token}"
                conn.request(method, path, body=json.dumps(body or {}).encode("utf-8") if method == "POST" else b"", headers=hdrs)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8")
                conn.close()
                return resp.status, json.loads(raw)

            code = TOTPVerifier.generate_code(runtime.totp_secrets["admin_1"])
            _, adm = req("POST", "/api/v1/auth/login", {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code})
            tok = adm["access_token"]

            # Malformed JSON rejected
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            conn.request("POST", "/api/v1/workflow/vault/upload", body=b"{bad", headers={"Host": "127.0.0.1", "Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 400)
            conn.close()

            st_demo, demo_res = req("POST", "/api/v1/workflow/vault/load-demo", {}, tok)
            self.assertEqual(st_demo, 200)
            self.assertEqual(demo_res["total_questions"], 3000)
        finally:
            server.shutdown()
            server.server_close()
            runtime.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
