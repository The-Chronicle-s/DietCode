# Ghost Paper — Data Lifecycle Security (At Rest, In Transit, In Use)

## 1. Data-at-Rest Protections
- **Question Bank & Paper Packages**: Envelope encryption (AES-256-GCM DEKs wrapped by versioned KEKs in `AdvancedKMSProvider` / `EnvelopeCipher`) with domain-separated AAD (`question:{id}:{setter}`, `paper-pkg:{paper_id}:{centre_id}:{version}:{type}`).
- **Backups & Central Audit**: Encrypted backups (`BackupManager`) and append-only SHA-256 hash-chained + Ed25519-signed audit logs (`TamperEvidentAuditStore`, `CryptographicDataPassport`).
- **Production Pending**: PostgreSQL 16+ RLS ([003_data_protection_rls.sql](file:///Users/punithm/desktop/HACK/infra/db/003_data_protection_rls.sql)), external HSM/KMS (`ProductionHSMKMSAdapter`), and WORM checkpoint replication.

## 2. Data-in-Transit Protections
- **Gateway & API**: Nginx TLS 1.3 configuration ([ghostpaper-gateway.conf](file:///Users/punithm/desktop/HACK/infra/nginx/ghostpaper-gateway.conf)), local TLS 1.3 handshake verified (`test_tls_1_3_local_handshake`), Cloudflare WAF/DDoS policy template, and Docker internal network segmentation (`data_net`, `kms_net` with `internal: true`).
- **Offline Transfers**: Centre-bound encrypted packages (`SignedEncryptedPaperPackage`) paired with 148-byte Ed25519-signed `OfflineReleaseAuthorization` (`<= 200` bytes).

## 3. Data-in-Use Protections & Limitations
- **Metadata-Only Selection**: `PaperSelectionEngine` selects 90 questions/paper across 500 centres using only `QuestionMetadata` — never plaintext questions or decryption keys.
- **Simulated Confidential Computing & Threshold Keys**: `SecureExecutionSimulator` and `SimulatedThresholdKeyService` validate policy gates and 3-of-5 Shamir reconstruction in local software; production confidential computing requires real hardware TEEs (Intel TDX / AMD SEV-SNP / ARM TrustZone) and TPM 2.0.
- **Physical / Analog Caveat**: Software and cryptographic controls cannot prevent physical screen photography or out-of-band analog leakage once a paper is legitimately decrypted and displayed at an examination centre.
