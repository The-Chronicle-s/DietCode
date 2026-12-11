"""Automated security tests for Ghost Paper Module 5: Hardware & Offline Centre Security."""

import hashlib
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Set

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
    PaperPackageCryptoService,
    TrusteeCryptoService,
)
from hardware_security import (
    DeviceRegistry,
    HardwareSecurityError,
    MAX_OFFLINE_AUTH_BYTES,
    OfflineCentreAgent,
    OfflineProvisioningService,
    SimulatedSecureBootVerifier,
    SimulatedTEEAttestationProvider,
    SimulatedTPM2Provider,
    SimulatedTrustedClock,
    TrustedTimeError,
)
from network_security import RateLimitRule, SecurityConfig, SecurityGateway


SYNTHETIC_SIGNING_KEY = "test-only-32-byte-signing-key-0123456789"


class TestModule5HardwareOfflineSecurity(unittest.TestCase):
    """Covers all 16 mandatory Module 5 security tests."""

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

        self.adm_secret = TOTPVerifier.generate_secret()
        self.auth.register_user("u-adm-1", "admin_1", "AdminPass!99", Role.ADMIN, mfa_secret=self.adm_secret)
        self.kms.create_signing_key("k-pkg-signer", owner_id="u-adm-1", version="pkg-v1")
        self.kms.create_signing_key("k-offline-auth", owner_id="u-adm-1", version="oa-v1")

        self.trustee_secrets = {}
        for idx in range(1, 6):
            uid = f"u-tr-{idx}"
            sec = TOTPVerifier.generate_secret()
            self.trustee_secrets[uid] = sec
            self.auth.register_user(uid, f"trustee_{idx}", f"TrusteePass!{idx}0", Role.TRUSTEE, mfa_secret=sec)
            self.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")

        self.release_t = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
        self.release_epoch = int(self.release_t.timestamp())
        self.expiry_epoch = self.release_epoch + 7200

        self.store.set_release_state(PaperReleaseState("PAPER-A", self.release_t))
        self.store.set_release_state(PaperReleaseState("PAPER-B", self.release_t))
        self.store.set_centre_binding(CentreCredentialBinding("CTR-001", "PAPER-A", time.time() + 3600))
        self.store.set_centre_binding(CentreCredentialBinding("CTR-002", "PAPER-B", time.time() + 3600))

        self.registry = DeviceRegistry()
        self.pcr_clean = hashlib.sha256(b"ghostpaper-clean-boot-v1").hexdigest()
        self.registry.register_device(
            "DEV-CTR-001",
            "CTR-001",
            self.pcr_clean,
            SimulatedTPM2Provider(),
            SimulatedSecureBootVerifier(self.pcr_clean, True),
            SimulatedTEEAttestationProvider(True),
        )
        self.registry.register_device(
            "DEV-CTR-002",
            "CTR-002",
            self.pcr_clean,
            SimulatedTPM2Provider(),
            SimulatedSecureBootVerifier(self.pcr_clean, True),
            SimulatedTEEAttestationProvider(True),
        )

        self.provisioner = OfflineProvisioningService(
            self.kms, self.auth.access_controller, self.paper_crypto, self.registry
        )

    def _login_admin(self):
        code = TOTPVerifier.generate_code(self.adm_secret)
        tok = self.auth.login("admin_1", "AdminPass!99", "10.7.0.1", mfa_code=code)
        return self.auth.authenticate_request(tok.access_token)

    def _approve_quorum(self, paper_id: str, count: int = 3) -> None:
        for idx in range(1, count + 1):
            uid = f"u-tr-{idx}"
            code = TOTPVerifier.generate_code(self.trustee_secrets[uid])
            tok = self.auth.login(f"trustee_{idx}", f"TrusteePass!{idx}0", f"10.7.1.{idx}", mfa_code=code)
            c, s = self.auth.authenticate_request(tok.access_token)
            self.trustee_crypto.sign_and_record_approval(c, s, paper_id, f"k-tr-{idx}")

    def _provision_a(self):
        adm_c, adm_s = self._login_admin()
        return self.provisioner.provision_centre_bundle(
            claims=adm_c,
            session=adm_s,
            centre_id="CTR-001",
            paper_id="PAPER-A",
            device_id="DEV-CTR-001",
            version="v1",
            pkg_version_num=1,
            package_type="PAPER_A",
            plaintext_paper=b"SYNTHETIC_OFFLINE_PAPER_A_90Q",
            pkg_signing_key_id="k-pkg-signer",
            auth_signing_key_id="k-offline-auth",
            release_time_t_epoch=self.release_epoch,
            expires_at_epoch=self.expiry_epoch,
            counter=1,
        )

    def test_01_14_16_offline_release_and_auth_size_under_200_bytes(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()

        # Test 16: Offline authorisation size <= 200 bytes (exact 148 bytes)
        self.assertLessEqual(len(bundle.offline_auth_bytes), MAX_OFFLINE_AUTH_BYTES)
        self.assertEqual(len(bundle.offline_auth_bytes), 148)

        # Test 1 & 14: Offline release works without internet at T
        clock = SimulatedTrustedClock(self.release_t)
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        pt = agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)
        self.assertEqual(pt, b"SYNTHETIC_OFFLINE_PAPER_A_90Q")

    def test_02_centre_a_cannot_release_centre_b_paper(self) -> None:
        self._approve_quorum("PAPER-B", count=3)
        adm_c, adm_s = self._login_admin()
        bundle_b = self.provisioner.provision_centre_bundle(
            adm_c, adm_s, "CTR-002", "PAPER-B", "DEV-CTR-002", "v1", 1, "PAPER_B",
            b"SYNTHETIC_PAPER_B", "k-pkg-signer", "k-offline-auth",
            self.release_epoch, self.expiry_epoch, counter=1,
        )
        clock = SimulatedTrustedClock(self.release_t)
        agent_a = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(HardwareSecurityError):
            agent_a.release_paper_offline(bundle_b, bundle_b.package.fingerprint_sha256)

    def test_03_modified_package_rejected(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()
        tampered_pkg = replace(bundle.package, ciphertext_b64="AAAA" + bundle.package.ciphertext_b64[4:])
        tampered_bundle = replace(bundle, package=tampered_pkg)
        clock = SimulatedTrustedClock(self.release_t)
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(CryptoSecurityError):
            agent.release_paper_offline(tampered_bundle, bundle.package.fingerprint_sha256)

    def test_04_invalid_offline_authorisation_signature_rejected(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()
        bad_auth = bundle.offline_auth_bytes[:-1] + bytes([bundle.offline_auth_bytes[-1] ^ 0xFF])
        bad_bundle = replace(bundle, offline_auth_bytes=bad_auth)
        clock = SimulatedTrustedClock(self.release_t)
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(CryptoSecurityError):
            agent.release_paper_offline(bad_bundle, bundle.package.fingerprint_sha256)

    def test_05_expired_authorisation_rejected(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()
        clock = SimulatedTrustedClock(datetime.fromtimestamp(self.expiry_epoch + 10, tz=timezone.utc))
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(HardwareSecurityError):
            agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

    def test_06_replayed_nonce_and_counter_rejected(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()
        clock = SimulatedTrustedClock(self.release_t)
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)
        with self.assertRaises(HardwareSecurityError):
            agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

    def test_07_08_09_trusted_time_early_release_rollback_and_fail_closed(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()

        # Test 7: Before time T
        clock = SimulatedTrustedClock(self.release_t - timedelta(minutes=5))
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(HardwareSecurityError):
            agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

        # Test 8: Local clock rollback detected
        clock.set_time(self.release_t - timedelta(minutes=10))
        with self.assertRaises(TrustedTimeError):
            agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

        # Test 9: Missing trusted-time assurance fails closed
        clock.set_available(False)
        with self.assertRaises(TrustedTimeError):
            agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

    def test_10_11_unauthorised_and_revoked_device_rejected(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()
        clock = SimulatedTrustedClock(self.release_t)

        # Test 10: Unauthorised / unregistered device
        unauth_agent = OfflineCentreAgent("CTR-001", "DEV-ROGUE-999", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(HardwareSecurityError):
            unauth_agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

        # Test 11: Revoked device rejected
        self.registry.revoke_device("DEV-CTR-001")
        revoked_agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        with self.assertRaises(HardwareSecurityError):
            revoked_agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

    def test_12_13_two_approvals_insufficient_three_required(self) -> None:
        # Test 12: 2 approvals cannot authorise offline provisioning
        self._approve_quorum("PAPER-A", count=2)
        with self.assertRaises(AuthorizationError):
            self._provision_a()

        # Test 13: 3rd distinct approval satisfies quorum
        uid3 = "u-tr-3"
        code3 = TOTPVerifier.generate_code(self.trustee_secrets[uid3])
        tok3 = self.auth.login("trustee_3", "TrusteePass!30", "10.7.1.3", mfa_code=code3)
        c3, s3 = self.auth.authenticate_request(tok3.access_token)
        self.trustee_crypto.sign_and_record_approval(c3, s3, "PAPER-A", "k-tr-3")
        bundle = self._provision_a()
        self.assertEqual(len(bundle.offline_auth_bytes), 148)

    def test_15_reconnection_sync_idempotent_no_duplicates(self) -> None:
        self._approve_quorum("PAPER-A", count=3)
        bundle = self._provision_a()
        clock = SimulatedTrustedClock(self.release_t)
        agent = OfflineCentreAgent("CTR-001", "DEV-CTR-001", self.registry, clock, self.kms, "k-offline-auth")
        agent.release_paper_offline(bundle, bundle.package.fingerprint_sha256)

        synced_ids: Set[str] = set()
        first_sync = agent.sync_audits_on_reconnect(self.gateway, synced_ids)
        second_sync = agent.sync_audits_on_reconnect(self.gateway, synced_ids)
        self.assertEqual(first_sync, 1)
        self.assertEqual(second_sync, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
