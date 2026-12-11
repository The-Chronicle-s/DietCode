# Ghost Paper — Module 3: Database Security & Data Protection

## 1. Architecture & Data Isolation

Module 3 protects Ghost Paper's 3,000 questions (10 topics, 40 setters), 500 unique centre papers (including Paper A / Paper B packages and fingerprints), and encrypted backups using defense-in-depth across PostgreSQL deployment controls and the Python data-protection layer.

| Control | Implementation / File | Status |
| :--- | :--- | :--- |
| Envelope Encryption & KEK Rotation | [kms.py](file:///Users/punithm/desktop/HACK/data_protection/kms.py), [encryption.py](file:///Users/punithm/desktop/HACK/data_protection/encryption.py) | **Implemented & tested locally** (`LocalSimulatedKMSProvider` + OpenSSL AES-256-CBC + HMAC-SHA256; uses `AESGCM` when `cryptography` is installed) |
| Parameterized Repository & Package Integrity | [repository.py](file:///Users/punithm/desktop/HACK/data_protection/repository.py) | **Implemented & tested locally** (`SecureDataRepository` on SQLite) |
| Encrypted Backups & Restore Verification | [backup.py](file:///Users/punithm/desktop/HACK/data_protection/backup.py) | **Implemented & tested locally** (`BackupManager`) |
| PostgreSQL TLS 1.3 & SCRAM-SHA-256 Config | [postgresql.conf](file:///Users/punithm/desktop/HACK/infra/db/postgresql.conf), [pg_hba.conf](file:///Users/punithm/desktop/HACK/infra/db/pg_hba.conf) | **Deployment template** (requires PostgreSQL 16+ host) |
| PostgreSQL Least-Privilege Roles & RLS | [003_data_protection_rls.sql](file:///Users/punithm/desktop/HACK/infra/db/003_data_protection_rls.sql) | **Deployment template** (requires PostgreSQL 16+ host) |

## 2. Envelope Encryption & Key Rotation (Module 4 Interface)

- **No plaintext keys in DB or source code**: Each question record and paper package is encrypted with a unique 256-bit Data Encryption Key (DEK) wrapped by `KMSProvider`.
- **AAD Binding**:
  - Questions bind `question:{question_id}:{setter_id}` as Authenticated Associated Data (AAD).
  - Paper packages bind `paper:{paper_id}:{centre_id}:{version}` as AAD, plus a SHA-256 integrity digest and independent `fingerprint` (keeping Paper A and Paper B distinguishable).
- **Rotation**: `KMSProvider.rotate_kek()` advances `active_key_version` (e.g., `kek-v1` → `kek-v2`) while retaining older KEK versions for unwrapping existing records.
- **Module 4 Integration**: Implement the `KMSProvider` abstract base class in Module 4 and pass it to `EnvelopeCipher(kms)`. `LocalSimulatedKMSProvider` is strictly for local/test execution.

## 3. Integration with Modules 1 & 2

- **Module 1 (`SecurityGateway` / Network Segmentation)**:
  - PostgreSQL runs exclusively on `data_net` (`internal: true` in [docker-compose.network.yml](file:///Users/punithm/desktop/HACK/infra/docker/docker-compose.network.yml)) with no public ports.
  - All database security events (bulk export blocks, tampering, invalid fingerprints, backup/restore events) are logged via `gateway.logger.log_event(...)` without exposing plaintext questions or keys.
- **Module 2 (`AuthService` / `AccessController`)**:
  - `SecureDataRepository` validates active non-revoked sessions and delegates object-level checks to `AccessController.authorize_setter_question`, `authorize_admin_operation`, and `authorize_centre_paper_access` (3-of-5 quorum, time `>= T`, centre-to-paper binding, nonce/counter anti-replay).
  - Metadata-only selection (`list_question_metadata`) returns only `(question_id, topic, setter_id)` without decrypting question content.

## 4. Backup & Disaster Recovery Procedures

- **Recommended Schedule & Objectives (Target Policy)**:
  - Automated encrypted backups every **6 hours** and immediately after question-bank freeze and paper generation.
  - Target RPO: `<= 6 hours` (or `0` with synchronous WAL archiving); Target RTO: `<= 30 minutes`.
- **Restore Procedure**:
  1. Authenticate as MFA-verified `admin` and verify `backup_sha256` via `BackupManager.verify_and_restore(...)`.
  2. Restore into an isolated staging DB on `data_net` and verify sample decryption via `KMSProvider` before promoting.
  3. Backups are protected against unauthorized deletion (`BackupManager.delete_backup` enforces immutable retention policy).

## 5. Deployment Instructions

1. Mount TLS certificates (`/etc/postgresql/ssl/server.crt`, `server.key`) and apply [postgresql.conf](file:///Users/punithm/desktop/HACK/infra/db/postgresql.conf) and [pg_hba.conf](file:///Users/punithm/desktop/HACK/infra/db/pg_hba.conf).
2. Apply migrations [002_auth_rbac_schema.sql](file:///Users/punithm/desktop/HACK/infra/db/002_auth_rbac_schema.sql) and [003_data_protection_rls.sql](file:///Users/punithm/desktop/HACK/infra/db/003_data_protection_rls.sql).
3. Configure pooled `postgresql+psycopg` connections with `sslmode=verify-full` and set `app.current_user_id` / `app.current_centre_id` per transaction for PostgreSQL RLS.
