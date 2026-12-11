"""Automated cryptographic security tests for Ghost Paper Module 4."""

import base64
import json
import secrets
import time
import unittest
from dataclasses import replace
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
from crypto_security import (
    CryptoSecurityError,
    LocalDevKMSProvider,
    NonceGuard,
    PaperPackageCryptoService,
    ProductionHSMKMSAdapter,
    TrusteeCryptoService,
    aes_256_gcm_decrypt,
    aes_256_gcm_encrypt,
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
)
from data_protection import EnvelopeCipher
from network_security import RateLimitRule, SecurityConfig, SecurityGateway


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestModule4CryptographyAndKMS(unittest.TestCase):
    """Covers all 16 mandatory Module 4 security tests and Module 1-3 integration."""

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
        self.trustee_crypto = TrusteeCryptoService(self.kms, self.auth.access_controller)
        self.paper_crypto = PaperPackageCryptoService(self.kms, self.auth.access_controller)

        # Synthetic accounts & signing keys
        self.adm_secret = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        self.kms.create_signing_key("k-release", owner_id="u-adm-1", version="rel-v1")
        self.kms.create_signing_key("k-pkg-signer", owner_id="u-adm-1", version="pkg-v1")

        self.trustee_secrets = {}
        for idx in range(1, 6):
            uid = f"u-tr-{idx}"
            sec = TOTPVerifier.generate_secret()
            self.trustee_secrets[uid] = sec
            self.auth.register_user(uid, f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)
            self.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")

        self.auth.register_user("u-ctr-a", "centre_a", "CentrePass!A1", Role.CENTRE, centre_id="CTR-001")
        self.auth.register_user("u-ctr-b", "centre_b", "CentrePass!B2", Role.CENTRE, centre_id="CTR-002")

        exp = time.time() + 3600
        self.store.set_centre_binding(CentreCredentialBinding("CTR-001", "PAPER-A", exp))
        self.store.set_centre_binding(CentreCredentialBinding("CTR-002", "PAPER-B", exp))
        self.past_t = datetime.now(timezone.utc) - timedelta(seconds=10)
        self.store.set_release_state(PaperReleaseState("PAPER-A", self.past_t))
        self.store.set_release_state(PaperReleaseState("PAPER-B", self.past_t))

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.auth.login("admin_1", "AdminPass!99", "10.6.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def _login_trustee(self, idx: int):
        uid = f"u-tr-{idx}"
        code = TOTPVerifier.generate_code(self.trustee_secrets[uid])
        tok = self.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", f"10.6.1.{idx}", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def _approve_quorum(self, paper_id: str, count: int = 3) -> None:
        for idx in range(1, count + 1):
            c, s = self._login_trustee(idx)
            self.trustee_crypto.sign_and_record_approval(c, s, paper_id, f"k-tr-{idx}")

    def test_01_aes_gcm_encryption_and_decryption(self) -> None:
        key = secrets.token_bytes(32)
        aad = b"domain:test-question"
        pt = b"SYNTHETIC_QUESTION_DATA_AES_GCM"
        iv, ct, tag = aes_256_gcm_encrypt(key, pt, aad)
        self.assertNotEqual(ct, pt)
        self.assertEqual(aes_256_gcm_decrypt(key, iv, ct, tag, aad), pt)

    def test_02_ciphertext_modification_detected(self) -> None:
        key = secrets.token_bytes(32)
        aad = b"domain:test-integrity"
        iv, ct, tag = aes_256_gcm_encrypt(key, b"SYNTHETIC_SECRET", aad)
        tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with self.assertRaises(CryptoSecurityError):
            aes_256_gcm_decrypt(key, iv, tampered_ct, tag, aad)

    def test_03_incorrect_key_rejected(self) -> None:
        key1 = secrets.token_bytes(32)
        key2 = secrets.token_bytes(32)
        iv, ct, tag = aes_256_gcm_encrypt(key1, b"SYNTHETIC_SECRET", b"aad")
        with self.assertRaises(CryptoSecurityError):
            aes_256_gcm_decrypt(key2, iv, ct, tag, b"aad")

    def test_04_nonce_reuse_prevented(self) -> None:
        guard = NonceGuard()
        key = secrets.token_bytes(32)
        fixed_nonce = secrets.token_bytes(12)
        aes_256_gcm_encrypt(key, b"msg1", b"aad", nonce=fixed_nonce, nonce_guard=guard, key_id="k1")
        with self.assertRaises(CryptoSecurityError):
            aes_256_gcm_encrypt(key, b"msg2", b"aad", nonce=fixed_nonce, nonce_guard=guard, key_id="k1")

    def test_05_key_rotation_preserves_existing_records(self) -> None:
        # Also proves compatibility with Module 3's EnvelopeCipher
        cipher = EnvelopeCipher(self.kms)
        env_v1 = cipher.encrypt(b"SYNTHETIC_Q_V1", "question:Q1:u1")
        self.assertEqual(env_v1.kek_version, "kek-v1")

        new_ver = self.kms.rotate_kek()
        self.assertEqual(new_ver, "kek-v2")
        env_v2 = cipher.encrypt(b"SYNTHETIC_Q_V2", "question:Q2:u1")
        self.assertEqual(env_v2.kek_version, "kek-v2")

        self.assertEqual(cipher.decrypt(env_v1, "question:Q1:u1"), b"SYNTHETIC_Q_V1")
        self.assertEqual(cipher.decrypt(env_v2, "question:Q2:u1"), b"SYNTHETIC_Q_V2")

    def test_06_revoked_key_rejected(self) -> None:
        wrapped = self.kms.generate_data_key("ctx-revoke")
        self.kms.revoke_kek(wrapped.kek_version)
        with self.assertRaises(CryptoSecurityError):
            self.kms.unwrap_data_key(wrapped.kek_version, wrapped.wrapped_dek_b64, "ctx-revoke")

        # Revoked trustee signing key is also rejected
        self.kms.revoke_signing_key("k-tr-4")
        c4, s4 = self._login_trustee(4)
        with self.assertRaises(CryptoSecurityError):
            self.trustee_crypto.sign_and_record_approval(c4, s4, "PAPER-A", "k-tr-4")

    def test_07_invalid_digital_signature_rejected(self) -> None:
        priv, pub = generate_ed25519_keypair()
        sig = ed25519_sign(priv, "domain:test", b"valid-message")
        self.assertTrue(ed25519_verify(pub, "domain:test", b"valid-message", sig))
        self.assertFalse(ed25519_verify(pub, "domain:test", b"tampered-message", sig))
        self.assertFalse(ed25519_verify(pub, "domain:other", b"valid-message", sig))

    def test_08_paper_a_and_paper_b_cryptographic_separation(self) -> None:
        pkg_a = self.paper_crypto.encrypt_paper_package(
            "PAPER-A", "CTR-001", "v1", "PAPER_A", b"SYNTHETIC_PAPER_A_90Q", "k-pkg-signer", "u-adm-1"
        )
        pkg_b = self.paper_crypto.encrypt_paper_package(
            "PAPER-B", "CTR-002", "v1", "PAPER_B", b"SYNTHETIC_PAPER_B_90Q", "k-pkg-signer", "u-adm-1"
        )
        self.assertNotEqual(pkg_a.wrapped_dek_b64, pkg_b.wrapped_dek_b64)
        self.assertNotEqual(pkg_a.iv_b64, pkg_b.iv_b64)
        self.assertNotEqual(pkg_a.fingerprint_sha256, pkg_b.fingerprint_sha256)
        self.assertNotEqual(pkg_a.signature_b64, pkg_b.signature_b64)

    def test_09_centre_a_cannot_decrypt_centre_b_package(self) -> None:
        self._approve_quorum("PAPER-B", count=3)
        pkg_b = self.paper_crypto.encrypt_paper_package(
            "PAPER-B", "CTR-002", "v1", "PAPER_B", b"SYNTHETIC_PAPER_B_ONLY", "k-pkg-signer", "u-adm-1"
        )
        tok_a = self.auth.login("centre_a", "CentrePass!A1", "10.6.2.1")
        c_a, s_a = self.auth.authenticate_request(tok_a.access_token)

        with self.assertRaises(AuthorizationError):
            self.paper_crypto.verify_and_decrypt_paper_package(c_a, s_a, pkg_b, nonce="n-ab", counter=1)

    def test_10_11_12_trustee_signatures_and_quorum(self) -> None:
        # 2 trustee approvals cannot satisfy quorum
        self._approve_quorum("PAPER-A", count=2)
        adm_c, adm_s = self._login_admin()
        with self.assertRaises(AuthorizationError):
            self.trustee_crypto.authorize_and_sign_release(adm_c, adm_s, "PAPER-A", "k-release")

        # Test 10: Duplicate trustee signature rejected
        c1, s1 = self._login_trustee(1)
        with self.assertRaises(AuthorizationError):
            self.trustee_crypto.sign_and_record_approval(c1, s1, "PAPER-A", "k-tr-1")

        # Test 12: 3rd distinct valid trustee satisfies quorum & produces signed release
        c3, s3 = self._login_trustee(3)
        self.trustee_crypto.sign_and_record_approval(c3, s3, "PAPER-A", "k-tr-3")
        rel_auth = self.trustee_crypto.authorize_and_sign_release(adm_c, adm_s, "PAPER-A", "k-release")
        self.assertEqual(len(rel_auth.approved_trustees), 3)

    def test_13_admin_cannot_bypass_trustee_approval(self) -> None:
        adm_c, adm_s = self._login_admin()
        with self.assertRaises(CryptoSecurityError):
            self.trustee_crypto.sign_and_record_approval(adm_c, adm_s, "PAPER-A", "k-tr-1")
        with self.assertRaises(AuthorizationError):
            self.trustee_crypto.authorize_and_sign_release(adm_c, adm_s, "PAPER-A", "k-release")

    def test_14_early_release_blocked_before_time_t(self) -> None:
        future_t = datetime.now(timezone.utc) + timedelta(hours=3)
        self.store.set_release_state(PaperReleaseState("PAPER-EARLY", future_t))
        self._approve_quorum("PAPER-EARLY", count=3)

        adm_c, adm_s = self._login_admin()
        with self.assertRaises(AuthorizationError):
            self.trustee_crypto.authorize_and_sign_release(
                adm_c, adm_s, "PAPER-EARLY", "k-release", now=future_t - timedelta(minutes=1)
            )

    def test_15_tampered_metadata_and_package_substitution_rejected(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        pkg_a = self.paper_crypto.encrypt_paper_package(
            "PAPER-A", "CTR-001", "v1", "PAPER_A", b"SYNTHETIC_PAPER_A_REAL", "k-pkg-signer", "u-adm-1"
        )
        tok_a = self.auth.login("centre_a", "CentrePass!A1", "10.6.3.1")
        c_a, s_a = self.auth.authenticate_request(tok_a.access_token)

        # Metadata tampering (changing package_type or version) fails signature/AAD check
        tampered_meta = replace(pkg_a, package_type="PAPER_B")
        with self.assertRaises(CryptoSecurityError):
            self.paper_crypto.verify_and_decrypt_paper_package(
                c_a, s_a, tampered_meta, nonce="n-meta", counter=1
            )

        # Valid package decrypts cleanly
        pt = self.paper_crypto.verify_and_decrypt_paper_package(
            c_a, s_a, pkg_a, nonce="n-ok", counter=2
        )
        self.assertEqual(pt, b"SYNTHETIC_PAPER_A_REAL")

        # Production HSM adapter contract raises NotImplementedError if unconfigured
        with self.assertRaises(NotImplementedError):
            ProductionHSMKMSAdapter().generate_data_key("ctx")

    def test_16_no_plaintext_keys_or_questions_in_audit_logs(self) -> None:
        pkg = self.paper_crypto.encrypt_paper_package(
            "PAPER-A", "CTR-001", "v1", "PAPER_A", b"SYNTHETIC_CONFIDENTIAL_Q_TEXT", "k-pkg-signer", "u-adm-1"
        )
        logs = json.dumps(self.gateway.logger.events)
        self.assertNotIn("SYNTHETIC_CONFIDENTIAL_Q_TEXT", logs)
        self.assertNotIn("BEGIN PRIVATE KEY", logs)
        self.assertNotIn(pkg.wrapped_dek_b64, logs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
