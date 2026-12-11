"""Automated security tests for Ghost Paper Module 3: Database Security & Data Protection."""

import json
import os
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

from auth_access import (
    AuthService,
    AuthStateStore,
    AuthorizationError,
    CentreCredentialBinding,
    PaperReleaseState,
    Role,
    TOTPVerifier,
    TokenService,
)
from data_protection import (
    BackupError,
    BackupManager,
    DatabaseAccessError,
    EnvelopeCipher,
    LocalSimulatedKMSProvider,
    SecureDataRepository,
)
from network_security import RateLimitRule, SecurityConfig, SecurityGateway


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestDatabaseSecurityAndProtection(unittest.TestCase):
    """Tests all 12 mandatory Module 3 security requirements plus KEK rotation."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "ghostpaper_test.db")
        self.gateway = SecurityGateway(
            config=SecurityConfig(default_rate_limit=RateLimitRule(max_requests=200, window_seconds=60))
        )
        self.store = AuthStateStore()
        self.auth = AuthService(
            gateway=self.gateway,
            store=self.store,
            token_service=TokenService(SYNTHETIC_SIGNING_KEY),
        )
        self.kms = LocalSimulatedKMSProvider()
        self.cipher = EnvelopeCipher(self.kms)
        self.repo = SecureDataRepository(
            db_path=self.db_path,
            cipher=self.cipher,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
        )
        self.backup_mgr = BackupManager(
            cipher=self.cipher,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
        )

        # Synthetic accounts
        self.auth.register_user("u-set-a", "setter_a", "SetterPass!A1", Role.SETTER)
        self.auth.register_user("u-set-b", "setter_b", "SetterPass!B2", Role.SETTER)
        self.adm_secret = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        self.auth.register_user("u-aud-1", "auditor_1", "AuditPass!77", Role.AUDITOR)
        self.auth.register_user("u-ctr-a", "centre_a", "CentrePass!A1", Role.CENTRE, centre_id="CTR-001")
        self.auth.register_user("u-ctr-b", "centre_b", "CentrePass!B2", Role.CENTRE, centre_id="CTR-002")

        self.trustee_secrets = {}
        for idx in range(1, 4):
            sec = TOTPVerifier.generate_secret()
            self.trustee_secrets[f"u-tr-{idx}"] = sec
            self.auth.register_user(f"u-tr-{idx}", f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)

        exp = time.time() + 3600
        self.store.set_centre_binding(CentreCredentialBinding("CTR-001", "PAPER-A", exp))
        self.store.set_centre_binding(CentreCredentialBinding("CTR-002", "PAPER-B", exp))
        past_t = datetime.now(timezone.utc) - timedelta(seconds=10)
        self.store.set_release_state(PaperReleaseState("PAPER-A", past_t))
        self.store.set_release_state(PaperReleaseState("PAPER-B", past_t))

        for pid in ("PAPER-A", "PAPER-B"):
            for idx in range(1, 4):
                code = TOTPVerifier.generate_code(self.trustee_secrets[f"u-tr-{idx}"])
                tok = self.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", f"10.1.0.{idx}", mfa_code=code)
                c, s = self.auth.authenticate_request(tok.access_token)
                self.auth.access_controller.record_trustee_approval(c, s, pid)

    def tearDown(self) -> None:
        self.repo.close()
        self.tmpdir.cleanup()

    def _login_setter(self, username: str, password: str):
        tok = self.auth.login(username, password, "10.2.0.1")
        return self.auth.authenticate_request(tok.access_token)

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.auth.login("admin_1", "AdminPass!99", "10.2.0.2", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def test_01_sql_injection_parameterized_protection(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        self.repo.store_question(c_a, s_a, "Q-1", "Algorithms", "SYNTHETIC_Q1_SECRET_TEXT")

        # Parameterized query treats SQLi payload as literal string, returning not found
        with self.assertRaises(DatabaseAccessError):
            self.repo.get_question(c_a, s_a, "Q-1' OR '1'='1")

        # Metadata filter with SQLi payload returns empty list, never dumps table
        rows = self.repo.list_question_metadata(c_a, s_a, topic="Algorithms' OR '1'='1")
        self.assertEqual(rows, [])

    def test_02_unauthorised_database_access_rejected(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        self.repo.store_question(c_a, s_a, "Q-2", "Crypto", "SYNTHETIC_Q2_TEXT")
        self.auth.revoke_session(s_a.session_id, "10.2.0.1")

        with self.assertRaises(DatabaseAccessError):
            self.repo.get_question(c_a, s_a, "Q-2")

    def test_03_setter_isolation_and_metadata_only_selection(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        c_b, s_b = self._login_setter("setter_b", "SetterPass!B2")
        self.repo.store_question(c_a, s_a, "Q-A1", "Networks", "SYNTHETIC_SETTER_A_ONLY")

        # Setter B cannot read Setter A's question
        with self.assertRaises(AuthorizationError):
            self.repo.get_question(c_b, s_b, "Q-A1")

        # Metadata-only selection never returns plaintext
        meta = self.repo.list_question_metadata(c_b, s_b, topic="Networks")
        self.assertEqual(len(meta), 1)
        self.assertNotIn("SYNTHETIC_SETTER_A_ONLY", json.dumps(meta))

    def test_04_centre_a_cannot_access_centre_b_paper(self) -> None:
        adm_c, adm_s = self._login_admin()
        self.repo.store_paper_package(
            adm_c, adm_s, "PAPER-B", "CTR-002", "v1", ["Q-1"], b"SYNTHETIC_PAPER_B_DATA", "fp-paper-b"
        )
        tok_a = self.auth.login("centre_a", "CentrePass!A1", "10.3.0.1")
        c_a, s_a = self.auth.authenticate_request(tok_a.access_token)

        with self.assertRaises(AuthorizationError):
            self.repo.fetch_centre_paper(
                c_a, s_a, "CTR-002", "PAPER-B", "v1", "fp-paper-b", nonce="n1", counter=1
            )

    def test_05_unauthorised_database_exports_blocked(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        adm_c, adm_s = self._login_admin()
        for claims, sess in ((c_a, s_a), (adm_c, adm_s)):
            with self.assertRaises(DatabaseAccessError):
                self.repo.attempt_bulk_export(claims, sess)

    def test_06_encrypted_storage_hides_plaintext_questions_and_supports_rotation(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        secret_text = "CONFIDENTIAL_SYNTHETIC_QUESTION_BODY_99123"
        self.repo.store_question(c_a, s_a, "Q-ENC-1", "OS", secret_text)

        # Inspect raw SQLite storage directly
        raw_conn = sqlite3.connect(self.db_path)
        row = raw_conn.execute("SELECT * FROM gp_questions WHERE question_id = 'Q-ENC-1'").fetchone()
        raw_conn.close()
        self.assertNotIn(secret_text, json.dumps(row))

        # Rotate KEK and verify old record still decrypts
        new_ver = self.kms.rotate_kek()
        self.assertEqual(new_ver, "kek-v2")
        self.assertEqual(self.repo.get_question(c_a, s_a, "Q-ENC-1"), secret_text)

    def test_07_tampered_encrypted_paper_package_rejected(self) -> None:
        adm_c, adm_s = self._login_admin()
        self.repo.store_paper_package(
            adm_c, adm_s, "PAPER-A", "CTR-001", "v1", ["Q-1"], b"SYNTHETIC_PAPER_A_CONTENT", "fp-a-1"
        )
        # Tamper with ciphertext in DB directly
        raw_conn = sqlite3.connect(self.db_path)
        with raw_conn:
            raw_conn.execute(
                "UPDATE gp_paper_packages SET ciphertext_b64 = 'AAAA' WHERE paper_id = 'PAPER-A'"
            )
        raw_conn.close()

        tok_a = self.auth.login("centre_a", "CentrePass!A1", "10.3.0.1")
        c_a, s_a = self.auth.authenticate_request(tok_a.access_token)
        with self.assertRaises(DatabaseAccessError):
            self.repo.fetch_centre_paper(
                c_a, s_a, "CTR-001", "PAPER-A", "v1", "fp-a-1", nonce="n-tamper", counter=1
            )

    def test_08_invalid_paper_fingerprint_detected(self) -> None:
        adm_c, adm_s = self._login_admin()
        self.repo.store_paper_package(
            adm_c, adm_s, "PAPER-A", "CTR-001", "v1", ["Q-1"], b"SYNTHETIC_PAPER_A_CONTENT", "fp-valid-a"
        )
        tok_a = self.auth.login("centre_a", "CentrePass!A1", "10.3.0.1")
        c_a, s_a = self.auth.authenticate_request(tok_a.access_token)

        with self.assertRaises(DatabaseAccessError):
            self.repo.fetch_centre_paper(
                c_a, s_a, "CTR-001", "PAPER-A", "v1", "fp-wrong-fingerprint", nonce="n-fp", counter=1
            )

    def test_09_backup_encryption_and_restore_integrity(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        self.repo.store_question(c_a, s_a, "Q-BKP-1", "DB", "SYNTHETIC_BACKUP_SECRET_Q")

        adm_c, adm_s = self._login_admin()
        bkp_file = os.path.join(self.tmpdir.name, "gp_backup.enc.json")
        restored_db = os.path.join(self.tmpdir.name, "restored.db")

        receipt = self.backup_mgr.create_encrypted_backup(
            adm_c, adm_s, self.repo.raw_connection_for_backup(), bkp_file
        )
        with open(bkp_file, "r", encoding="utf-8") as fh:
            bkp_text = fh.read()
        self.assertNotIn("SYNTHETIC_BACKUP_SECRET_Q", bkp_text)

        # Clean verify & restore succeeds
        self.backup_mgr.verify_and_restore(adm_c, adm_s, bkp_file, restored_db, receipt.backup_sha256)
        restored_repo = SecureDataRepository(
            db_path=restored_db,
            cipher=self.cipher,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
        )
        self.assertEqual(restored_repo.get_question(c_a, s_a, "Q-BKP-1"), "SYNTHETIC_BACKUP_SECRET_Q")
        restored_repo.close()

        # Tampered backup is rejected
        with open(bkp_file, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["envelope"]["ciphertext_b64"] = "TAMPERED=="
        with open(bkp_file, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

        with self.assertRaises(BackupError):
            self.backup_mgr.verify_and_restore(adm_c, adm_s, bkp_file, restored_db, receipt.backup_sha256)

        # Backup deletion blocked
        with self.assertRaises(BackupError):
            self.backup_mgr.delete_backup(adm_c, adm_s, bkp_file)

    def test_10_database_roles_prevent_unauthorised_writes_and_deletes(self) -> None:
        aud_tok = self.auth.login("auditor_1", "AuditPass!77", "10.4.0.1")
        aud_c, aud_s = self.auth.authenticate_request(aud_tok.access_token)
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")

        with self.assertRaises(DatabaseAccessError):
            self.repo.store_question(aud_c, aud_s, "Q-AUD", "Security", "Forbidden")
        with self.assertRaises(DatabaseAccessError):
            self.repo.store_paper_package(aud_c, aud_s, "P-AUD", "CTR-001", "v1", [], b"x", "fp")
        with self.assertRaises(DatabaseAccessError):
            self.repo.delete_question(c_a, s_a, "Q-1")

    def test_11_paper_a_and_paper_b_separately_identifiable(self) -> None:
        adm_c, adm_s = self._login_admin()
        self.repo.store_paper_package(
            adm_c, adm_s, "PAPER-A", "CTR-001", "v1", ["Q-1", "Q-2"], b"SYNTHETIC_PAPER_A_BODY", "fp-A-unique"
        )
        self.repo.store_paper_package(
            adm_c, adm_s, "PAPER-B", "CTR-002", "v1", ["Q-3", "Q-4"], b"SYNTHETIC_PAPER_B_BODY", "fp-B-unique"
        )

        tok_a = self.auth.login("centre_a", "CentrePass!A1", "10.5.0.1")
        c_a, s_a = self.auth.authenticate_request(tok_a.access_token)
        tok_b = self.auth.login("centre_b", "CentrePass!B2", "10.5.0.2")
        c_b, s_b = self.auth.authenticate_request(tok_b.access_token)

        out_a = self.repo.fetch_centre_paper(c_a, s_a, "CTR-001", "PAPER-A", "v1", "fp-A-unique", "na-1", 1)
        out_b = self.repo.fetch_centre_paper(c_b, s_b, "CTR-002", "PAPER-B", "v1", "fp-B-unique", "nb-1", 1)
        self.assertEqual(out_a, b"SYNTHETIC_PAPER_A_BODY")
        self.assertEqual(out_b, b"SYNTHETIC_PAPER_B_BODY")
        self.assertNotEqual(out_a, out_b)

    def test_12_audit_logs_do_not_expose_secrets_or_plaintext(self) -> None:
        c_a, s_a = self._login_setter("setter_a", "SetterPass!A1")
        plaintext = "TOP_SECRET_EXAM_QUESTION_777"
        self.repo.store_question(c_a, s_a, "Q-LOG-1", "Math", plaintext)

        all_logs = json.dumps(self.gateway.logger.events)
        self.assertNotIn(plaintext, all_logs)
        self.assertNotIn("SetterPass!A1", all_logs)
        self.assertNotIn(SYNTHETIC_SIGNING_KEY, all_logs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
