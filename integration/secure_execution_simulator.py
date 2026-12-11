"""SIMULATED CONFIDENTIAL COMPUTING: Policy gate using Module 5 hardware/time interfaces.

WARNING: All TPM, TEE, Secure Boot, and attestation checks here are software
simulations for research/testing. Do NOT describe as real hardware-backed protection.
"""

import secrets
from dataclasses import dataclass
from typing import Tuple

from auth_access import PaperReleaseState
from crypto_security import AdvancedKMSProvider, CryptoSecurityError
from hardware_security import (
    DeviceRegistry,
    HardwareSecurityError,
    OfflineReleaseAuthorization,
    TrustedTimeSource,
)
from hardware_security.offline_auth import DOMAIN_OFFLINE_AUTH, hash_id_16


@dataclass(frozen=True)
class SimulatedExecutionReport:
    """Explicitly labelled simulated confidential-computing policy evaluation."""

    simulation_notice: str
    allowed: bool
    device_id: str
    centre_id: str
    paper_id: str
    checked_at_iso: str
    checks_passed: Tuple[str, ...]


class SecureExecutionSimulator:
    """Evaluates all 8 simulated confidential-computing checks before offline paper decryption."""

    SIMULATION_NOTICE = (
        "SIMULATION_ONLY: TPM 2.0, Secure Boot, Measured Boot, TEE attestation, and trusted time "
        "are software-simulated for research validation."
    )

    def __init__(
        self,
        device_registry: DeviceRegistry,
        kms: AdvancedKMSProvider,
        auth_signing_key_id: str,
    ) -> None:
        self._devices = device_registry
        self._kms = kms
        self._auth_key_id = auth_signing_key_id

    def verify_execution_environment(
        self,
        device_id: str,
        centre_id: str,
        paper_id: str,
        offline_auth_bytes: bytes,
        trusted_clock: TrustedTimeSource,
        release_state: PaperReleaseState,
    ) -> SimulatedExecutionReport:
        # 1-5. Device identity, revocation, centre binding, Secure Boot, Measured Boot, TEE attestation
        device = self._devices.verify_device(device_id, centre_id)
        boot = device.secure_boot.get_boot_measurement()
        att = device.tee.attest(device_id, secrets.token_bytes(16))
        if not boot.secure_boot_enabled or boot.pcr_digest_hex != device.expected_pcr_hex or not att.valid:
            raise HardwareSecurityError("Simulated confidential computing boot/TEE check failed")

        # 6. Device authorisation signature & bindings
        auth = OfflineReleaseAuthorization.from_bytes(offline_auth_bytes)
        if not self._kms.verify(
            key_id=self._auth_key_id,
            domain=DOMAIN_OFFLINE_AUTH,
            message=auth.header_bytes(),
            signature=auth.signature,
        ):
            raise CryptoSecurityError("Invalid offline authorisation signature")
        if auth.centre_id_hash != hash_id_16(centre_id) or auth.device_id_hash != hash_id_16(device_id):
            raise HardwareSecurityError("Offline authorisation centre/device binding mismatch")
        if auth.paper_id_hash != hash_id_16(paper_id):
            raise HardwareSecurityError("Offline authorisation paper_id mismatch")

        # 7. Trusted time (fails closed on unavailable or rolled-back clock)
        now_dt = trusted_clock.current_utc()
        now_epoch = int(now_dt.timestamp())
        if now_epoch >= auth.expires_at:
            raise HardwareSecurityError("Offline authorisation expired")

        # 8. Paper identity & 3-of-5 release policy at >= T
        if auth.quorum_count < 3 or not release_state.is_released(now=now_dt):
            raise HardwareSecurityError("Release policy not satisfied (requires 3-of-5 quorum and time >= T)")
        if now_epoch < auth.release_time_t:
            raise HardwareSecurityError("Early release blocked before scheduled time T")

        return SimulatedExecutionReport(
            simulation_notice=self.SIMULATION_NOTICE,
            allowed=True,
            device_id=device_id,
            centre_id=centre_id,
            paper_id=paper_id,
            checked_at_iso=now_dt.isoformat(),
            checks_passed=(
                "device_identity",
                "secure_boot",
                "measured_boot",
                "tee_attestation",
                "centre_binding",
                "device_authorisation",
                "trusted_time",
                "paper_release_policy",
            ),
        )
