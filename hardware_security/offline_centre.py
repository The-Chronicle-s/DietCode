"""Offline centre provisioning, air-gapped paper release, and audit sync."""

import base64
import hashlib
import secrets
import threading
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from auth_access import AccessController, AuthorizationError, SessionRecord, TokenClaims
from crypto_security import (
    AdvancedKMSProvider,
    CryptoSecurityError,
    PaperPackageCryptoService,
    SignedEncryptedPaperPackage,
    aes_256_gcm_decrypt,
)
from network_security import SecurityGateway

from .device import DeviceRegistry
from .interfaces import HardwareSecurityError
from .offline_auth import DOMAIN_OFFLINE_AUTH, OfflineReleaseAuthorization, hash_id_16
from .trusted_time import TrustedTimeSource


@dataclass(frozen=True)
class OfflineProvisionedBundle:
    """Preloaded offline bundle for a single centre device (no shared centre keys)."""

    centre_id: str
    paper_id: str
    device_id: str
    package: SignedEncryptedPaperPackage
    sealed_dek_blob: bytes
    offline_auth_bytes: bytes


@dataclass(frozen=True)
class OfflineAuditEvent:
    """Tamper-evident hash-chained offline release audit record."""

    event_id: str
    centre_id: str
    paper_id: str
    device_id: str
    released_at_iso: str
    prev_hash: str
    record_hash: str


class OfflineProvisioningService:
    """Prepares centre-bound offline packages and 148-byte signed release authorisations."""

    def __init__(
        self,
        kms: AdvancedKMSProvider,
        access_controller: AccessController,
        paper_crypto: PaperPackageCryptoService,
        device_registry: DeviceRegistry,
    ) -> None:
        self._kms = kms
        self._access = access_controller
        self._paper_crypto = paper_crypto
        self._devices = device_registry

    def provision_centre_bundle(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        centre_id: str,
        paper_id: str,
        device_id: str,
        version: str,
        pkg_version_num: int,
        package_type: str,
        plaintext_paper: bytes,
        pkg_signing_key_id: str,
        auth_signing_key_id: str,
        release_time_t_epoch: int,
        expires_at_epoch: int,
        counter: int = 1,
    ) -> OfflineProvisionedBundle:
        # 1. Require MFA-verified admin pipeline
        self._access.authorize_admin_operation(claims, session)

        # 2. Enforce 3-of-5 distinct trustee quorum from Module 2
        release_state = self._access._store.get_release_state(paper_id)  # noqa: SLF001
        if release_state is None or not release_state.is_quorum_met():
            raise AuthorizationError("Cannot provision offline release: 3-of-5 trustee quorum not met")

        # 3. Verify target centre device
        device = self._devices.verify_device(device_id, centre_id)

        # 4. Encrypt & sign centre-specific paper package via Module 4
        pkg = self._paper_crypto.encrypt_paper_package(
            paper_id=paper_id,
            centre_id=centre_id,
            version=version,
            package_type=package_type,
            plaintext_paper=plaintext_paper,
            signing_key_id=pkg_signing_key_id,
            signer_actor_id=claims.user_id,
        )

        # 5. Unwrap DEK for this specific centre package and seal into device's TPM
        context = f"paper:{paper_id}:{centre_id}:{version}:{package_type}"
        dek = self._kms.unwrap_data_key(pkg.kek_version, pkg.wrapped_dek_b64, context)
        sealed_dek = device.tpm.seal_key(
            key_id=f"{centre_id}:{paper_id}",
            key_bytes=dek,
            pcr_digest_hex=device.expected_pcr_hex,
        )

        # 6. Issue compact <=200-byte signed offline release authorisation
        auth = OfflineReleaseAuthorization.issue(
            kms=self._kms,
            signing_key_id=auth_signing_key_id,
            signer_actor_id=claims.user_id,
            centre_id=centre_id,
            paper_id=paper_id,
            device_id=device_id,
            pkg_version_num=pkg_version_num,
            release_time_t=release_time_t_epoch,
            expires_at=expires_at_epoch,
            nonce=secrets.token_bytes(12),
            counter=counter,
            quorum_count=len(release_state.approvals),
        )
        return OfflineProvisionedBundle(
            centre_id=centre_id,
            paper_id=paper_id,
            device_id=device_id,
            package=pkg,
            sealed_dek_blob=sealed_dek,
            offline_auth_bytes=auth.to_bytes(),
        )


class OfflineCentreAgent:
    """Air-gapped centre release agent operating without internet connectivity."""

    def __init__(
        self,
        centre_id: str,
        device_id: str,
        device_registry: DeviceRegistry,
        trusted_clock: TrustedTimeSource,
        kms_verifier: AdvancedKMSProvider,
        auth_signing_key_id: str,
    ) -> None:
        self._centre_id = centre_id
        self._device_id = device_id
        self._devices = device_registry
        self._clock = trusted_clock
        self._kms = kms_verifier
        self._auth_key_id = auth_signing_key_id
        self._seen_nonces: Set[bytes] = set()
        self._last_counter = 0
        self._audit_chain: List[OfflineAuditEvent] = []
        self._last_hash = "0" * 64
        self._lock = threading.Lock()

    def release_paper_offline(
        self,
        bundle: OfflineProvisionedBundle,
        expected_fingerprint: str,
    ) -> bytes:
        with self._lock:
            return self._release_paper_offline_locked(bundle, expected_fingerprint)

    def _release_paper_offline_locked(
        self,
        bundle: OfflineProvisionedBundle,
        expected_fingerprint: str,
    ) -> bytes:
        # 1. Verify centre device identity, revocation, Secure Boot & TEE
        device = self._devices.verify_device(self._device_id, self._centre_id)

        # 2. Parse & verify compact offline authorisation signature
        auth = OfflineReleaseAuthorization.from_bytes(bundle.offline_auth_bytes)
        if not self._kms.verify(
            key_id=self._auth_key_id,
            domain=DOMAIN_OFFLINE_AUTH,
            message=auth.header_bytes(),
            signature=auth.signature,
        ):
            raise CryptoSecurityError("Invalid offline authorisation signature")

        # 3. Verify centre, paper, device bindings & quorum >= 3
        if auth.centre_id_hash != hash_id_16(self._centre_id):
            raise HardwareSecurityError("Offline authorisation belongs to a different centre")
        if auth.paper_id_hash != hash_id_16(bundle.package.paper_id):
            raise HardwareSecurityError("Offline authorisation does not match package paper_id")
        if auth.device_id_hash != hash_id_16(self._device_id):
            raise HardwareSecurityError("Offline authorisation belongs to a different device")
        if auth.quorum_count < 3:
            raise HardwareSecurityError("Offline authorisation quorum count < 3")

        # 4. Anti-replay nonce & monotonic counter check
        if auth.nonce in self._seen_nonces or auth.counter <= self._last_counter:
            raise HardwareSecurityError("Replayed offline authorisation nonce or counter")

        # 5. Trusted time verification (fails closed on missing/rolled-back clock)
        now_dt = self._clock.current_utc()
        now_epoch = int(now_dt.timestamp())
        if now_epoch >= auth.expires_at:
            raise HardwareSecurityError("Offline authorisation expired")
        if now_epoch < auth.release_time_t:
            raise HardwareSecurityError("Early release blocked: current time is before scheduled time T")

        # 6. Verify package fingerprint & Ed25519 signature before decryption
        pkg = bundle.package
        if pkg.centre_id != self._centre_id:
            raise HardwareSecurityError("Package centre_id mismatch")
        if pkg.fingerprint_sha256 != expected_fingerprint:
            raise CryptoSecurityError("Package fingerprint mismatch")

        sig_payload = PaperPackageCryptoService._sig_payload(  # noqa: SLF001
            pkg.paper_id,
            pkg.centre_id,
            pkg.version,
            pkg.package_type,
            pkg.fingerprint_sha256,
            pkg.ciphertext_b64,
            pkg.auth_tag_b64,
        )
        if not self._kms.verify(
            key_id=pkg.signing_key_id,
            domain=PaperPackageCryptoService.DOMAIN_PACKAGE,
            message=sig_payload,
            signature=base64.b64decode(pkg.signature_b64),
        ):
            raise CryptoSecurityError("Offline package digital signature verification failed")

        # 7. Unseal centre-device DEK from TPM and decrypt with AES-256-GCM
        boot = device.secure_boot.get_boot_measurement()
        dek = device.tpm.unseal_key(
            key_id=f"{self._centre_id}:{pkg.paper_id}",
            sealed_blob=bundle.sealed_dek_blob,
            current_pcr_hex=boot.pcr_digest_hex,
        )
        aad = PaperPackageCryptoService._aad(pkg.paper_id, pkg.centre_id, pkg.version, pkg.package_type)  # noqa: SLF001
        plaintext = aes_256_gcm_decrypt(
            dek,
            base64.b64decode(pkg.iv_b64),
            base64.b64decode(pkg.ciphertext_b64),
            base64.b64decode(pkg.auth_tag_b64),
            aad,
        )

        # 8. Commit anti-replay state and append tamper-evident audit record
        self._seen_nonces.add(auth.nonce)
        self._last_counter = auth.counter
        device.tpm.increment_monotonic_counter(f"release:{pkg.paper_id}")

        event_id = hashlib.sha256(
            f"{self._centre_id}:{pkg.paper_id}:{auth.counter}:{now_dt.isoformat()}".encode("utf-8")
        ).hexdigest()[:24]
        rec_hash = hashlib.sha256(
            f"{self._last_hash}|{event_id}|{self._centre_id}|{pkg.paper_id}|{now_dt.isoformat()}".encode("utf-8")
        ).hexdigest()
        event = OfflineAuditEvent(
            event_id=event_id,
            centre_id=self._centre_id,
            paper_id=pkg.paper_id,
            device_id=self._device_id,
            released_at_iso=now_dt.isoformat(),
            prev_hash=self._last_hash,
            record_hash=rec_hash,
        )
        self._audit_chain.append(event)
        self._last_hash = rec_hash
        return plaintext

    def get_offline_audits(self) -> List[OfflineAuditEvent]:
        return list(self._audit_chain)

    def sync_audits_on_reconnect(
        self, gateway: SecurityGateway, synced_event_ids: Set[str]
    ) -> int:
        """Idempotently sync offline audit events to central gateway without duplicating or overwriting."""
        synced_count = 0
        for ev in self._audit_chain:
            if ev.event_id in synced_event_ids:
                continue
            gateway.logger.log_event(
                event_type="offline_centre_release_synced",
                severity="INFO",
                action="ALLOW",
                client_ip="offline-sync",
                method="SYNC",
                path="/api/v1/centres/offline-sync",
                reason="Offline release audit synced",
                details={
                    "event_id": ev.event_id,
                    "centre_id": ev.centre_id,
                    "paper_id": ev.paper_id,
                    "device_id": ev.device_id,
                    "record_hash": ev.record_hash,
                },
            )
            synced_event_ids.add(ev.event_id)
            synced_count += 1
        return synced_count
