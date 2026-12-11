# Ghost Paper — Module 5: Hardware Security & Offline Centre Protection

## 1. Architecture Overview

Module 5 enables the 100 internet-isolated examination centres to verify and decrypt their assigned encrypted paper package at scheduled time `T` without internet access, while preserving the 3-of-5 trustee quorum and zero shared-key guarantees.

## 2. Offline Authorisation Binary Format (148 Bytes <= 200-Byte Limit)

`OfflineReleaseAuthorization` ([offline_auth.py](file:///Users/punithm/desktop/HACK/hardware_security/offline_auth.py)) uses packed big-endian binary encoding (`!B16s16sHQQ12sIB16s64s`):

| Field | Size (Bytes) | Description |
| :--- | :---: | :--- |
| `version` | 1 | Format version (`1`) |
| `centre_id_hash` | 16 | `SHA-256(centre_id)[:16]` |
| `paper_id_hash` | 16 | `SHA-256(paper_id)[:16]` |
| `pkg_version_num` | 2 | Package version (`uint16`) |
| `release_time_t` | 8 | Scheduled release UTC epoch (`uint64`) |
| `expires_at` | 8 | Authorisation expiry UTC epoch (`uint64`) |
| `nonce` | 12 | Random anti-replay nonce |
| `counter` | 4 | Monotonic anti-replay counter (`uint32`) |
| `quorum_count` | 1 | Distinct trustee approval count (`>= 3`) |
| `device_id_hash` | 16 | `SHA-256(device_id)[:16]` |
| `signature` | 64 | Ed25519 signature over the 84-byte header |
| **Total** | **148 bytes** | **52 bytes under the 200-byte limit** |

## 3. Hardware Interfaces vs. Software Simulations

| Component | Interface | Local Simulation |
| :--- | :--- | :--- |
| TPM 2.0 Key Sealing & Monotonic Counters | `TPM2Provider` ([interfaces.py](file:///Users/punithm/desktop/HACK/hardware_security/interfaces.py)) | `SimulatedTPM2Provider` (in-memory AES-256-GCM sealing — **not real hardware**) |
| Secure Boot / Measured Boot | `SecureBootVerifier` | `SimulatedSecureBootVerifier` (**not real hardware**) |
| TEE Attestation | `TEEAttestationProvider` | `SimulatedTEEAttestationProvider` (**not real hardware**) |
| Trusted Time | `TrustedTimeSource` ([trusted_time.py](file:///Users/punithm/desktop/HACK/hardware_security/trusted_time.py)) | `SimulatedTrustedClock` (monotonic high-water mark rollback detection; fails closed when unavailable) |

**Trusted-Time Limitation:** Pure software clocks cannot guarantee absolute time security on a physically compromised host. Production centre devices must pair `TrustedTimeSource` with hardware RTC/TPM monotonic counters and/or signed external time (e.g., GNSS or Roughtime).

## 4. Integration with Modules 1–4

- **Module 1 (`SecurityGateway`)**: `OfflineCentreAgent.sync_audits_on_reconnect` idempotently replays offline hash-chained release events to `gateway.logger.log_event(...)` without duplicates.
- **Module 2 (`AccessController`)**: `OfflineProvisioningService` enforces MFA-verified admin authorization and checks Module 2's 3-of-5 `PaperReleaseState.is_quorum_met()` before provisioning.
- **Module 3 & Module 4 (`PaperPackageCryptoService` / `AdvancedKMSProvider`)**: Packages are encrypted with AES-256-GCM and signed with Ed25519; each centre device receives only its own TPM-sealed DEK (no shared key across centres).

## 5. Production Hardware Deployment Instructions

1. Replace `SimulatedTPM2Provider`, `SimulatedSecureBootVerifier`, and `SimulatedTEEAttestationProvider` with platform drivers (`tpm2-tss` / PKCS#11, UEFI Secure Boot PCR quotes, Intel SGX/TDX or ARM TrustZone attestation).
2. Register each centre device's expected PCR digest in `DeviceRegistry` prior to provisioning; revoke lost/compromised devices via `DeviceRegistry.revoke_device`.
3. Provision each offline centre device over an authenticated channel before exam day, then verify `OfflineCentreAgent.release_paper_offline` at `>= T` and sync audit chains upon reconnection.
