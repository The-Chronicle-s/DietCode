"""Automated tests for GHOST ZERO: Data Passport, Shamir 3-of-5, Confidential Computing & E2E."""

import hashlib
import json
import tempfile
import threading
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from auth_access import PaperReleaseState, Role, TOTPVerifier
from crypto_security import CryptoSecurityError, aes_256_gcm_decrypt, aes_256_gcm_encrypt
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
from integration import GhostZeroOrchestrator
from leak_forensics import ForensicStatus
from paper_generation import QuestionMetadata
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


class TestGhostZeroResearchIntegration(unittest.TestCase):
    """Tests Cryptographic Data Passport, Shamir 3-of-5, Simulated ConfComp & E2E."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pool = _build_3000_pool()
        cls.all_qids = {q.question_id for q in cls.pool}
        cls.centres_500 = [f"CTR-{i:03d}" for i in range(1, 501)]
        cls.bank_text = {
            q.question_id: f"Question {q.question_id}: Compute {q.topic_id} by {q.setter_id}."
            for q in cls.pool
        }

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.gz = GhostZeroOrchestrator(self.tmpdir.name, SYNTHETIC_SIGNING_KEY)
        p = self.gz.platform

        self.adm_secret = TOTPVerifier.generate_secret()
        p.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        p.auth.register_user("u-set-1", "setter_1", "SetterPass!11", Role.SETTER)

        self.trustee_secrets: Dict[str, str] = {}
        self.trustee_ids: List[str] = []
        for idx in range(1, 6):
            uid = f"u-tr-{idx}"
            self.trustee_ids.append(uid)
            sec = TOTPVerifier.generate_secret()
            self.trustee_secrets[uid] = sec
            p.auth.register_user(uid, f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)
            p.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")

        self.pcr_clean = hashlib.sha256(b"ghostpaper-clean-boot-v1").hexdigest()
        p.device_registry.register_device(
            "DEV-CTR-001", "CTR-001", self.pcr_clean,
            SimulatedTPM2Provider(), SimulatedSecureBootVerifier(self.pcr_clean, True), SimulatedTEEAttestationProvider(True),
        )

    def tearDown(self) -> None:
        self.gz.close()
        self.tmpdir.cleanup()

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.gz.platform.auth.login("admin_1", "AdminPass!99", "10.30.0.1", mfa_code=code)
        return self.gz.platform.auth.authenticate_request(tok.access_token)

    def _login_trustee(self, idx: int):
        uid = f"u-tr-{idx}"
        code = TOTPVerifier.generate_code(self.trustee_secrets[uid])
        tok = self.gz.platform.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", f"10.30.1.{idx}", mfa_code=code)
        return self.gz.platform.auth.authenticate_request(tok.access_token)

    def test_01_ghost_zero_end_to_end_lifecycle_and_passport(self) -> None:
        p = self.gz.platform
        adm_c, adm_s = self._login_admin()

        # 1. Question bank encryption (Module 3)
        set_tok = p.auth.login("setter_1", "SetterPass!11", "10.30.0.2")
        sc, ss = p.auth.authenticate_request(set_tok.access_token)
        p.repo.store_question(sc, ss, "Q-0001", "TOPIC-01", self.bank_text["Q-0001"])

        # 2. Metadata-only generation for 500 centres (Paper A & Paper B independently)
        papers_a, rep_a = p.paper_gen.generate_and_bind(
            adm_c, adm_s, self.pool, self.centres_500, self.all_qids, "k-gen", paper_type="PAPER_A"
        )
        papers_b, _ = p.paper_gen.generate_and_bind(
            adm_c, adm_s, self.pool, self.centres_500[:5], self.all_qids, "k-gen", paper_type="PAPER_B"
        )
        self.assertTrue(rep_a.within_threshold)
        pa = p.paper_gen.approve_paper(adm_c, adm_s, papers_a[0].paper_id, "k-gen")
        pb = p.paper_gen.approve_paper(adm_c, adm_s, papers_b[0].paper_id, "k-gen")
        self.assertNotEqual(pa.fingerprint_sha256, pb.fingerprint_sha256)

        # Record Passport events 1 & 2
        self.gz.passport.record_event(pa.paper_id, "PAPER_CREATED", "CTR-001", "ALLOW", pa.fingerprint_sha256)
        self.gz.passport.record_event(pa.paper_id, "PACKAGE_ENCRYPTED", "CTR-001", "ALLOW", "AES-256-GCM")

        # 3. Threshold 3-of-5 Shamir key split + Module 2/4 trustee approval
        release_t = datetime(2026, 12, 10, 15, 0, 0, tzinfo=timezone.utc)
        p.auth_store.set_release_state(PaperReleaseState(pa.paper_id, release_t))
        paper_key, shares = self.gz.threshold_keys.split_paper_key(pa.paper_id, self.trustee_ids, "release-v1")
        iv, ct, tag = aes_256_gcm_encrypt(paper_key, b"SYNTHETIC_THRESHOLD_PAPER_A", pa.paper_id.encode())

        tr_auths = []
        for idx in (1, 2, 3):
            tc, ts = self._login_trustee(idx)
            p.trustee_crypto.sign_and_record_approval(tc, ts, pa.paper_id, f"k-tr-{idx}")
            tr_auths.append((shares[idx - 1], tc, ts))
        self.gz.passport.record_event(pa.paper_id, "TRUSTEE_APPROVED", "CTR-001", "ALLOW", "3-of-5 quorum")

        reconstructed = self.gz.threshold_keys.reconstruct_paper_key(pa.paper_id, "release-v1", tr_auths)
        self.assertEqual(reconstructed, paper_key)
        self.assertEqual(aes_256_gcm_decrypt(reconstructed, iv, ct, tag, pa.paper_id.encode()), b"SYNTHETIC_THRESHOLD_PAPER_A")

        # 4. Centre assignment, offline bundle & transfer receipt
        bundle = p.offline_provisioner.provision_centre_bundle(
            adm_c, adm_s, "CTR-001", pa.paper_id, "DEV-CTR-001", "v1", 1, "PAPER_A",
            json.dumps(list(pa.question_ids)).encode("utf-8"),
            "k-pkg-signer", "k-offline-auth",
            int(release_t.timestamp()), int(release_t.timestamp()) + 7200, counter=1,
        )
        self.assertLessEqual(len(bundle.offline_auth_bytes), MAX_OFFLINE_AUTH_BYTES)
        self.gz.passport.record_event(pa.paper_id, "CENTRE_ASSIGNED", "CTR-001", "ALLOW", "DEV-CTR-001")
        self.gz.passport.record_event(pa.paper_id, "TRANSFER_RECEIPT", "CTR-001", "ALLOW", bundle.package.fingerprint_sha256)

        # 5. Simulated confidential computing + offline release at T
        clock = SimulatedTrustedClock(release_t)
        rel_state = p.auth_store.get_release_state(pa.paper_id)
        exec_rep = self.gz.secure_exec.verify_execution_environment(
            "DEV-CTR-001", "CTR-001", pa.paper_id, bundle.offline_auth_bytes, clock, rel_state
        )
        self.assertIn("SIMULATION_ONLY", exec_rep.simulation_notice)
        self.assertEqual(len(exec_rep.checks_passed), 8)
        self.gz.passport.record_event(pa.paper_id, "OFFLINE_DEVICE_VERIFIED", "CTR-001", "ALLOW", "SIM_CONF_COMP")

        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", p.device_registry, clock, p.kms, "k-offline-auth")
        pt = agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)
        self.assertEqual(json.loads(pt.decode("utf-8")), list(pa.question_ids))
        self.gz.passport.record_event(pa.paper_id, "SCHEDULED_RELEASE", "CTR-001", "ALLOW", "T-reached")
        self.gz.passport.record_event(pa.paper_id, "POST_EXAM_VERIFIED", "CTR-001", "ALLOW", "Integrity OK")

        # Verify complete 8-event Passport & Module 9 Ghost Command chain
        ok, msg = self.gz.passport.verify_passport(pa.paper_id)
        self.assertTrue(ok, msg)
        self.assertEqual(len(self.gz.passport.get_events(pa.paper_id)), 8)
        self.assertTrue(p.command.verify_audit().chain_valid)

        # 6. Forensic investigation & incident timeline
        leaked = [self.bank_text[qid] for qid in pa.question_ids[:20]]
        evd = p.forensics.upload_evidence(adm_c, adm_s, "gz_leak.json", json.dumps(leaked).encode("utf-8"), "tip", "k-forensics")
        f_rep = p.forensics.investigate_leak(adm_c, adm_s, evd.evidence_id, self.bank_text, papers_a[:5])
        self.assertEqual(f_rep.final_status, ForensicStatus.STRONG_MATCH)
        self.assertEqual(f_rep.candidate_source_papers[0].paper_id, pa.paper_id)

    def test_02_passport_tampering_deletion_reordering_detected(self) -> None:
        self.gz.passport.record_event("P-PSP", "PAPER_CREATED", "CTR-001", "ALLOW", "fp1")
        self.gz.passport.record_event("P-PSP", "PACKAGE_ENCRYPTED", "CTR-001", "ALLOW", "enc")
        self.gz.passport.record_event("P-PSP", "CENTRE_ASSIGNED", "CTR-001", "ALLOW", "ctr")
        self.assertTrue(self.gz.passport.verify_passport("P-PSP")[0])

        # Modified event
        chain = self.gz.passport._chains["P-PSP"]
        orig_2 = chain[1]
        chain[1] = replace(orig_2, policy_result="DENY")
        self.assertFalse(self.gz.passport.verify_passport("P-PSP")[0])
        chain[1] = orig_2

        # Reordered events
        chain[1], chain[2] = chain[2], chain[1]
        self.assertFalse(self.gz.passport.verify_passport("P-PSP")[0])
        chain[1], chain[2] = chain[2], chain[1]

        # Deleted event
        del chain[1]
        self.assertFalse(self.gz.passport.verify_passport("P-PSP")[0])

    def test_03_threshold_key_attacks_and_package_binding(self) -> None:
        key_a, shares_a = self.gz.threshold_keys.split_paper_key("PAPER-A", self.trustee_ids, "ctx-a")
        key_b, _ = self.gz.threshold_keys.split_paper_key("PAPER-B", self.trustee_ids, "ctx-b")
        iv_b, ct_b, tag_b = aes_256_gcm_encrypt(key_b, b"PAPER_B_SECRET", b"PAPER-B")

        t1_c, t1_s = self._login_trustee(1)
        t2_c, t2_s = self._login_trustee(2)
        t3_c, t3_s = self._login_trustee(3)

        # 2 shares rejected
        with self.assertRaises(CryptoSecurityError):
            self.gz.threshold_keys.reconstruct_paper_key("PAPER-A", "ctx-a", [(shares_a[0], t1_c, t1_s), (shares_a[1], t2_c, t2_s)])

        # Duplicate shares rejected
        with self.assertRaises(CryptoSecurityError):
            self.gz.threshold_keys.reconstruct_paper_key(
                "PAPER-A", "ctx-a", [(shares_a[0], t1_c, t1_s), (shares_a[0], t1_c, t1_s), (shares_a[1], t2_c, t2_s)]
            )

        # Tampered share rejected
        bad_share = replace(shares_a[2], share_bytes=b"\x00" * 32)
        with self.assertRaises(CryptoSecurityError):
            self.gz.threshold_keys.reconstruct_paper_key(
                "PAPER-A", "ctx-a", [(shares_a[0], t1_c, t1_s), (shares_a[1], t2_c, t2_s), (bad_share, t3_c, t3_s)]
            )

        # Wrong approval context rejected
        with self.assertRaises(CryptoSecurityError):
            self.gz.threshold_keys.reconstruct_paper_key(
                "PAPER-A", "wrong-ctx", [(shares_a[0], t1_c, t1_s), (shares_a[1], t2_c, t2_s), (shares_a[2], t3_c, t3_s)]
            )

        # Revoked share rejected
        self.gz.threshold_keys.revoke_share("PAPER-A", 3)
        with self.assertRaises(CryptoSecurityError):
            self.gz.threshold_keys.reconstruct_paper_key(
                "PAPER-A", "ctx-a", [(shares_a[0], t1_c, t1_s), (shares_a[1], t2_c, t2_s), (shares_a[2], t3_c, t3_s)]
            )

        # Reconstructed key for PAPER-A (using shares 1,2,4) cannot decrypt PAPER-B
        t4_c, t4_s = self._login_trustee(4)
        rec_a = self.gz.threshold_keys.reconstruct_paper_key(
            "PAPER-A", "ctx-a", [(shares_a[0], t1_c, t1_s), (shares_a[1], t2_c, t2_s), (shares_a[3], t4_c, t4_s)]
        )
        self.assertEqual(rec_a, key_a)
        with self.assertRaises(CryptoSecurityError):
            aes_256_gcm_decrypt(rec_a, iv_b, ct_b, tag_b, b"PAPER-B")

    def test_04_simulated_conf_comp_rejects_failures_and_concurrent_release(self) -> None:
        p = self.gz.platform
        adm_c, adm_s = self._login_admin()
        rel_t = datetime(2026, 12, 10, 15, 0, 0, tzinfo=timezone.utc)
        p.auth_store.set_release_state(PaperReleaseState("PAPER-CC", rel_t))
        for idx in (1, 2, 3):
            tc, ts = self._login_trustee(idx)
            p.trustee_crypto.sign_and_record_approval(tc, ts, "PAPER-CC", f"k-tr-{idx}")

        bundle = p.offline_provisioner.provision_centre_bundle(
            adm_c, adm_s, "CTR-001", "PAPER-CC", "DEV-CTR-001", "v1", 1, "PAPER_A",
            b"SYNTHETIC_CC_PAPER", "k-pkg-signer", "k-offline-auth",
            int(rel_t.timestamp()), int(rel_t.timestamp()) + 7200, counter=1,
        )
        rel_state = p.auth_store.get_release_state("PAPER-CC")

        # Failed attestation rejected
        p.device_registry.register_device(
            "DEV-BAD-TEE", "CTR-001", self.pcr_clean,
            SimulatedTPM2Provider(), SimulatedSecureBootVerifier(self.pcr_clean, True), SimulatedTEEAttestationProvider(False),
        )
        with self.assertRaises(HardwareSecurityError):
            self.gz.secure_exec.verify_execution_environment(
                "DEV-BAD-TEE", "CTR-001", "PAPER-CC", bundle.offline_auth_bytes, SimulatedTrustedClock(rel_t), rel_state
            )

        # Unavailable trusted time fails closed
        with self.assertRaises(TrustedTimeError):
            self.gz.secure_exec.verify_execution_environment(
                "DEV-CTR-001", "CTR-001", "PAPER-CC", bundle.offline_auth_bytes, SimulatedTrustedClock(rel_t, available=False), rel_state
            )

        # Concurrent release attempts on same offline agent: only 1 succeeds, replay blocked
        clock = SimulatedTrustedClock(rel_t)
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", p.device_registry, clock, p.kms, "k-offline-auth")
        ok_list: List[bytes] = []
        fail_list: List[Exception] = []
        lock = threading.Lock()

        def try_release():
            try:
                res = agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)
                with lock:
                    ok_list.append(res)
            except Exception as exc:
                with lock:
                    fail_list.append(exc)

        th1 = threading.Thread(target=try_release)
        th2 = threading.Thread(target=try_release)
        th1.start(); th2.start(); th1.join(); th2.join()
        self.assertEqual(len(ok_list), 1)
        self.assertEqual(len(fail_list), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
