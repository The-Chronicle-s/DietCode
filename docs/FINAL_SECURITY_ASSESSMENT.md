# Ghost Paper — Final Security Assessment (Module 10)

## 1. Original Requirements Validation

| Requirement | Status | Evidence / Notes |
| :--- | :---: | :--- |
| 500 examination centres | **PASS** | Verified in `test_paper_generation_fairness.py` and `test_end_to_end.py` |
| 100 centres operating offline at exam start | **PASS** | Verified via `OfflineProvisioningService` + `OfflineCentreAgent` (`test_hardware_offline_security.py`, `test_end_to_end.py`) |
| 3,000 questions, 10 topics × 300, 40 setters × 75 | **PASS** | Enforced by `validate_question_pool` |
| 90 questions/paper, 9/topic, max 6/setter | **PASS** | Enforced by `validate_paper_constraints` across all 500 generated papers |
| 3 distinct trustee approvals out of 5 | **PASS** | Enforced by `AccessController` + `TrusteeCryptoService` (Ed25519 + MFA) |
| No release before scheduled time T | **PASS** | Enforced in `PaperReleaseState.is_released` & `OfflineCentreAgent` |
| Centre-specific signed auth `< 200` bytes | **PASS** | Measured **148 bytes** (`!B16s16sHQQ12sIB16s64s`) |
| Separate Paper A and Paper B + fingerprints | **PASS** | Independent compositions, DEKs, nonces, fingerprints, and approvals |
| Fairness target `<= 0.5` marks gap | **PASS (Synthetic)** / **UNVERIFIED (Real Pilot Data)** | Verified `<= 0.5` (`0.0` gap) on synthetic calibrated items; real pilot calibration data required for production |

## 2. Confirmed Gaps & Deployment-Only Controls (Honest Assessment)

1. **Simulated Hardware & KMS Locally (`HIGH` if deployed as-is)**: `LocalDevKMSProvider`, `SimulatedTPM2Provider`, `SimulatedSecureBootVerifier`, `SimulatedTEEAttestationProvider`, and `SimulatedTrustedClock` are software test doubles. Real HSM, TPM 2.0, UEFI measured boot, and hardware RTC/GNSS/Roughtime are required in production.
2. **Database Engine (`MEDIUM` deployment gap)**: Local tests execute against `sqlite3`; PostgreSQL 16+ RLS (`003_data_protection_rls.sql`), `scram-sha-256`, and TLS 1.3 (`postgresql.conf`, `pg_hba.conf`) require a live PostgreSQL deployment on `data_net`.
3. **Password Hashing Fallback (`LOW` locally)**: `PasswordHasher` falls back to `hashlib.scrypt` when `argon2-cffi` is not installed; install `argon2-cffi` in production.
4. **External Edge & Notifications (`MEDIUM` deployment gap)**: Cloudflare WAF/DDoS (`waf-ddos-rules.json`), Nginx TLS 1.3 (`ghostpaper-gateway.conf`), UFW (`ufw-nftables.sh`), and external SIEM/Webhook `NotificationAdapter` are deployment templates not active locally.
