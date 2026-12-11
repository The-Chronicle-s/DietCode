"""Hardware security interfaces (TPM 2.0, Secure Boot, TEE) and local software simulations."""

import hashlib
import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict

from crypto_security import aes_256_gcm_decrypt, aes_256_gcm_encrypt


class HardwareSecurityError(Exception):
    """Raised on TPM unseal, secure boot, TEE attestation, or device integrity failure."""


@dataclass(frozen=True)
class BootMeasurement:
    """Measured boot PCR digest."""

    pcr_digest_hex: str
    secure_boot_enabled: bool


@dataclass(frozen=True)
class EnclaveAttestation:
    """TEE attestation report."""

    device_id: str
    measurement_hex: str
    challenge: bytes
    valid: bool


class TPM2Provider(ABC):
    """Abstract interface for TPM 2.0 key sealing and monotonic counters."""

    @abstractmethod
    def seal_key(self, key_id: str, key_bytes: bytes, pcr_digest_hex: str) -> bytes:
        """Seal key material to a specific PCR boot state."""

    @abstractmethod
    def unseal_key(self, key_id: str, sealed_blob: bytes, current_pcr_hex: str) -> bytes:
        """Unseal key material only if current PCR state matches."""

    @abstractmethod
    def increment_monotonic_counter(self, counter_id: str) -> int:
        """Atomically increment a hardware monotonic counter."""


class SecureBootVerifier(ABC):
    """Abstract interface for Secure Boot / Measured Boot verification."""

    @abstractmethod
    def get_boot_measurement(self) -> BootMeasurement:
        """Return current platform boot measurement."""


class TEEAttestationProvider(ABC):
    """Abstract interface for Trusted Execution Environment attestation."""

    @abstractmethod
    def attest(self, device_id: str, challenge: bytes) -> EnclaveAttestation:
        """Produce and verify a TEE attestation quote."""


# --- Clearly Labelled Local Software Simulations (NOT Real Hardware) ---


class SimulatedTPM2Provider(TPM2Provider):
    """SOFTWARE SIMULATION of TPM 2.0 for local development/testing only.

    WARNING: Does NOT provide hardware-backed root-of-trust protection.
    """

    def __init__(self) -> None:
        self._storage_root_key = secrets.token_bytes(32)
        self._counters: Dict[str, int] = {}

    def seal_key(self, key_id: str, key_bytes: bytes, pcr_digest_hex: str) -> bytes:
        aad = f"sim-tpm:{key_id}:{pcr_digest_hex}".encode("utf-8")
        iv, ct, tag = aes_256_gcm_encrypt(self._storage_root_key, key_bytes, aad)
        return iv + tag + ct

    def unseal_key(self, key_id: str, sealed_blob: bytes, current_pcr_hex: str) -> bytes:
        if len(sealed_blob) < 28:
            raise HardwareSecurityError("Malformed sealed TPM blob")
        iv, tag, ct = sealed_blob[:12], sealed_blob[12:28], sealed_blob[28:]
        aad = f"sim-tpm:{key_id}:{current_pcr_hex}".encode("utf-8")
        try:
            return aes_256_gcm_decrypt(self._storage_root_key, iv, ct, tag, aad)
        except Exception as exc:
            raise HardwareSecurityError("TPM unseal failed: PCR mismatch or tampered blob") from exc

    def increment_monotonic_counter(self, counter_id: str) -> int:
        val = self._counters.get(counter_id, 0) + 1
        self._counters[counter_id] = val
        return val


class SimulatedSecureBootVerifier(SecureBootVerifier):
    """SOFTWARE SIMULATION of Secure Boot / Measured Boot for local testing only."""

    def __init__(self, pcr_digest_hex: str = "", secure_boot_enabled: bool = True) -> None:
        self._pcr = pcr_digest_hex or hashlib.sha256(b"ghostpaper-clean-boot-v1").hexdigest()
        self._enabled = secure_boot_enabled

    def get_boot_measurement(self) -> BootMeasurement:
        return BootMeasurement(pcr_digest_hex=self._pcr, secure_boot_enabled=self._enabled)


class SimulatedTEEAttestationProvider(TEEAttestationProvider):
    """SOFTWARE SIMULATION of TEE attestation for local testing only."""

    def __init__(self, valid: bool = True) -> None:
        self._valid = valid

    def attest(self, device_id: str, challenge: bytes) -> EnclaveAttestation:
        measurement = hashlib.sha256(device_id.encode("utf-8") + challenge).hexdigest()
        return EnclaveAttestation(
            device_id=device_id,
            measurement_hex=measurement,
            challenge=challenge,
            valid=self._valid,
        )
