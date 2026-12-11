# Ghost Paper — Module 9: GHOST COMMAND (Central Audit Logs, Monitoring & Incident Response)

## 1. Central Event Normalization & Tamper-Evident Audit Store

`TamperEvidentAuditStore` ([audit_store.py](file:///Users/punithm/desktop/HACK/security_monitoring/audit_store.py)) normalizes events from Modules 1–8 (`M1_NETWORK` through `M8_FORENSICS`) into `NormalizedSecurityEvent` records persisted in SQLite (`gp_central_audit`).

- **Idempotency & Concurrency**: Duplicate `event_id`s return the existing record without altering the chain; `threading.Lock` serializes append operations.
- **Redaction**: Automatically redacts `password`, `token`, `authorization`, `secret`, `encryption_key`, `question_text`, `paper_content`, and `Bearer` tokens.
- **Tamper-Evidence**: Each record carries `prev_hash`, `record_hash` (SHA-256), and an Ed25519 `signature_b64` from Module 4's `AdvancedKMSProvider`.
- **Signed Checkpoints**: `create_checkpoint()` writes Ed25519-signed `SignedCheckpoint` records (`gp_audit_checkpoints`) to detect tail truncation or chain deletion. In production, replicate checkpoints to external append-only / WORM storage (e.g., S3 Object Lock) so a host-level compromise cannot delete both tables.

## 2. Cross-Module Correlation Scenarios

`CrossModuleCorrelator` ([correlator.py](file:///Users/punithm/desktop/HACK/security_monitoring/correlator.py)) correlates events across modules with deduplication and escalation (without accusing individuals or interrupting scheduled exams):

- **Scenario A (`CORR_SUSPICIOUS_ADMIN`)**: `unusual_login` + `bulk_question_access` + `paper_regeneration_attempt` → `CRITICAL`.
- **Scenario B (`CORR_INSIDER_LEAK`)**: `unusual_setter_activity` + `suspicious_access` + `forensic_leak_match` → `CRITICAL` chronological timeline.
- **Scenario C (`CORR_OFFLINE_CENTRE_ATTACK`)**: `device_identity_change` + `invalid_release_authorisation` + `replay_attempt` + `clock_rollback` → `CRITICAL`.
- **Scenario D (`CORR_TRUSTEE_ABUSE`)**: `approval_failure` + `duplicate_trustee_approval` + `suspicious_trustee_approval` → `HIGH` / `CRITICAL`.

## 3. RBAC, Dashboard & Notifications

- `GhostCommandEngine` ([command.py](file:///Users/punithm/desktop/HACK/security_monitoring/command.py)) enforces `AUDITOR` or MFA-verified `ADMIN` RBAC via Module 2's `AccessController` for event querying, audit export, and incident status transitions (`OPEN`, `ACKNOWLEDGED`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE`).
- **Notifications**: `LocalTestNotificationAdapter` is a local test double; production deployments should implement `NotificationAdapter` for external SIEM/PagerDuty/Webhook alerting.
