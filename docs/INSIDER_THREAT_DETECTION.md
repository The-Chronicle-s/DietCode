# Ghost Paper — Module 6: Insider Threat Detection & Behavioural Analysis

## 1. Layered Detection & Risk-Scoring Architecture

Module 6 ([detector.py](file:///Users/punithm/desktop/HACK/insider_threat/detector.py)) combines deterministic security rules, per-actor behavioural baselines, and statistical z-score anomaly detection without introducing external ML infrastructure or exposing question plaintext.

| Rule ID | Condition | Weight |
| :--- | :--- | :---: |
| `R01_BULK_QUESTION_ACCESS` / `R01_STATISTICAL_READ_SPIKE` | Question reads `>= threshold` in window or `z >= 3.0` above baseline | 45 / 30 |
| `R02_OUT_OF_TOPIC_ACCESS` | Access to a topic outside `baseline.assigned_topics` | 35 |
| `R03_CROSS_SETTER_ACCESS` | Attempted access to another setter's restricted question | 60 |
| `R04_OFF_HOURS_ACTIVITY` | Activity outside `baseline.normal_hours_utc` (excludes valid offline sync) | 25 |
| `R05_REPEATED_FAILURES` | `>= 3` failed access attempts in window | 30 |
| `R06_SUSPICIOUS_PAPER_OR_ADMIN_ACTION` | `paper_access_denied`, `tampered_package`, or `admin_policy_bypass_attempt` | 65 |
| `R07_UNUSUAL_TRUSTEE_BEHAVIOUR` | Duplicate trustee approval, revoked trustee key, or anomalous approval | 60 |
| `R08_MULTI_ACCOUNT_SHARED_RESOURCE` | `>= 3` distinct accounts accessing the same restricted resource in window | 40 |
| `R09_DB_BULK_EXPORT` | Unauthorised database bulk export attempt | 80 |
| `R10_CROSS_CENTRE_PROBING` | Repeated attempts to access another centre's data | 45–65 |
| `R11_SUSPICIOUS_DEVICE_CHANGE` | Unauthorised/revoked device or suspicious device replacement | 60 |
| `R12_AUDIT_TAMPER_ATTEMPT` | Attempt to alter or delete audit logs or backups | 90 |

### Severity & Response Policy
- **0–24 (`LOW`)**: `BASELINE_MONITOR`
- **25–54 (`MEDIUM`)**: `MONITOR_AND_LOG`
- **55–79 (`HIGH`)**: `NOTIFY_SECURITY_ADMIN` (step-up MFA / restrict non-exam bulk ops)
- **80–100 (`CRITICAL`)**: `ESCALATE_HUMAN_REVIEW` (notify security admin, preserve evidence)

**Policy Guardrails:** Risk scores are **investigative indicators only**, never proof of misconduct. The engine never auto-bans users, never revokes trustee approvals, and never interrupts a scheduled examination.

## 2. Alert Review, False-Positive Handling & Evidence Preservation

- `AlertAndEvidenceManager` ([evidence.py](file:///Users/punithm/desktop/HACK/insider_threat/evidence.py)) records alerts (`OPEN`), allows authorised `auditor` or MFA-verified `admin` accounts (enforced via Module 2 `AccessController`) to transition alerts to `ACKNOWLEDGED`, `RESOLVED_FALSE_POSITIVE`, or `ESCALATED`, and appends immutable SHA-256 hash-chained `EvidenceRecord` entries signed with Ed25519 (Module 4 `AdvancedKMSProvider`).
- Original evidence entries are never mutated or deleted during review; `verify_evidence_chain()` validates all hash links and Ed25519 checkpoints.

## 3. Integration with Modules 1–5

- **Module 1 (`SecurityGateway`)**: Alerts and review actions are logged through `gateway.logger.log_event(...)` with zero question plaintext or secrets.
- **Module 2 (`AccessController`)**: Alert listing and false-positive resolution enforce `AUDITOR` / MFA-verified `ADMIN` RBAC.
- **Modules 3, 4 & 5**: Consumes normalized telemetry from DB export/tamper checks (Module 3), trustee signature/key events (Module 4), and device/offline-sync events (Module 5), and signs evidence checkpoints using Module 4's `AdvancedKMSProvider`.

## 4. Detection Limitations

- Thresholds and statistical z-scores are tuned on synthetic baselines; production deployments should calibrate per-role baselines over historical non-exam periods and integrate real-time SIEM/SOAR alerting for human-in-the-loop triage.
