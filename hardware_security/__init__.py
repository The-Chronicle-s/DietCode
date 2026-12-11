"""Ghost Paper Module 5: Hardware Security & Offline Centre Protection."""

from .device import CentreDeviceRecord, DeviceRegistry
from .interfaces import (
    BootMeasurement,
    EnclaveAttestation,
    HardwareSecurityError,
    SecureBootVerifier,
    SimulatedSecureBootVerifier,
    SimulatedTEEAttestationProvider,
    SimulatedTPM2Provider,
    TEEAttestationProvider,
    TPM2Provider,
)
from .offline_auth import (
    MAX_OFFLINE_AUTH_BYTES,
    OfflineReleaseAuthorization,
)
from .offline_centre import (
    OfflineAuditEvent,
    OfflineCentreAgent,
    OfflineProvisionedBundle,
    OfflineProvisioningService,
)
from .trusted_time import SimulatedTrustedClock, TrustedTimeError, TrustedTimeSource

__all__ = [
    "BootMeasurement",
    "CentreDeviceRecord",
    "DeviceRegistry",
    "EnclaveAttestation",
    "HardwareSecurityError",
    "MAX_OFFLINE_AUTH_BYTES",
    "OfflineAuditEvent",
    "OfflineCentreAgent",
    "OfflineProvisionedBundle",
    "OfflineProvisioningService",
    "OfflineReleaseAuthorization",
    "SecureBootVerifier",
    "SimulatedSecureBootVerifier",
    "SimulatedTEEAttestationProvider",
    "SimulatedTPM2Provider",
    "SimulatedTrustedClock",
    "TEEAttestationProvider",
    "TPM2Provider",
    "TrustedTimeError",
    "TrustedTimeSource",
]
