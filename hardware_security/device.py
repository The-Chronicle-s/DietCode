"""Centre-device registration, binding, integrity verification, and revocation."""

import secrets
import threading
from dataclasses import dataclass
from typing import Dict, Optional

from .interfaces import (
    HardwareSecurityError,
    SecureBootVerifier,
    TEEAttestationProvider,
    TPM2Provider,
)


@dataclass
class CentreDeviceRecord:
    """Registered examination-centre hardware/device profile."""

    device_id: str
    centre_id: str
    expected_pcr_hex: str
    tpm: TPM2Provider
    secure_boot: SecureBootVerifier
    tee: TEEAttestationProvider
    revoked: bool = False


class DeviceRegistry:
    """Manages centre-bound devices, boot/TEE integrity verification, and revocation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._devices: Dict[str, CentreDeviceRecord] = {}

    def register_device(
        self,
        device_id: str,
        centre_id: str,
        expected_pcr_hex: str,
        tpm: TPM2Provider,
        secure_boot: SecureBootVerifier,
        tee: TEEAttestationProvider,
    ) -> CentreDeviceRecord:
        record = CentreDeviceRecord(
            device_id=device_id,
            centre_id=centre_id,
            expected_pcr_hex=expected_pcr_hex,
            tpm=tpm,
            secure_boot=secure_boot,
            tee=tee,
            revoked=False,
        )
        with self._lock:
            self._devices[device_id] = record
        return record

    def revoke_device(self, device_id: str) -> None:
        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None:
                raise HardwareSecurityError(f"Unknown device: {device_id}")
            rec.revoked = True

    def replace_device(
        self,
        old_device_id: str,
        new_device_id: str,
        centre_id: str,
        expected_pcr_hex: str,
        tpm: TPM2Provider,
        secure_boot: SecureBootVerifier,
        tee: TEEAttestationProvider,
    ) -> CentreDeviceRecord:
        self.revoke_device(old_device_id)
        return self.register_device(new_device_id, centre_id, expected_pcr_hex, tpm, secure_boot, tee)

    def verify_device(self, device_id: str, expected_centre_id: str) -> CentreDeviceRecord:
        with self._lock:
            rec = self._devices.get(device_id)
        if rec is None:
            raise HardwareSecurityError(f"Unauthorised device: {device_id}")
        if rec.revoked:
            raise HardwareSecurityError(f"Revoked device rejected: {device_id}")
        if rec.centre_id != expected_centre_id:
            raise HardwareSecurityError(f"Device {device_id} is bound to {rec.centre_id}, not {expected_centre_id}")

        boot = rec.secure_boot.get_boot_measurement()
        if not boot.secure_boot_enabled or boot.pcr_digest_hex != rec.expected_pcr_hex:
            raise HardwareSecurityError("Device Secure Boot or PCR measurement verification failed")

        attestation = rec.tee.attest(device_id, secrets.token_bytes(16))
        if not attestation.valid:
            raise HardwareSecurityError("Device TEE attestation failed")

        return rec
