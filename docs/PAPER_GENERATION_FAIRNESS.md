# Ghost Paper — Module 7: Unique Paper Generation & Examination Fairness

## 1. Metadata-Only Selection & Hard Constraints

`PaperSelectionEngine` ([selector.py](file:///Users/punithm/desktop/HACK/paper_generation/selector.py)) operates strictly on `QuestionMetadata` (`question_id`, `topic_id`, `setter_id`, `difficulty_label`, `calibrated_p_value`) using `secrets.SystemRandom()` (OS CSPRNG), without ever accessing question plaintext or decryption keys.

Enforced constraints ([models.py](file:///Users/punithm/desktop/HACK/paper_generation/models.py)):
- **Pool:** `3,000` unique questions (`10` topics × `300` each; `40` setters × `75` each).
- **Per Paper:** `90` unique question IDs, `9` per topic, maximum `6` per setter.
- **Uniqueness:** All `500` examination centres receive distinct question compositions; `PAPER_A` and `PAPER_B` remain independent with separate fingerprints and approval locks.

## 2. Fairness & Statistical Calibration Limitations

- `FairnessEvaluator` ([selector.py](file:///Users/punithm/desktop/HACK/paper_generation/selector.py)) evaluates expected-score gaps (`max_expected_score - min_expected_score`) against the `<= 0.5` marks target using calibrated item `calibrated_p_value`s (pilot expected score in `[0.0, 1.0]`).
- **Calibration Limitation:** Difficulty labels (`EASY`/`MEDIUM`/`HARD`) alone cannot verify the `<= 0.5`-mark fairness target. When `calibrated_p_value` is missing for any item, `FairnessEvaluator` explicitly reports `calibration_verified = False` (`UNVERIFIED`) rather than claiming fairness.

## 3. Integration with Modules 1–6

- **Module 1 (`SecurityGateway`)**: Emits sanitized `papers_generated` events to `gateway.logger.log_event(...)` without exposing seeds or question text.
- **Module 2 (`AccessController`)**: Requires MFA-verified `ADMIN` authorization for generation and approval locking.
- **Module 3 (`SecureDataRepository`)**: Reads question metadata via `list_question_metadata` (never plaintext) and verifies every selected `question_id` binds to an encrypted question record before acceptance.
- **Module 4 (`AdvancedKMSProvider`)**: Computes SHA-256 paper fingerprints and signs generation/approval audit chain entries with Ed25519 (`PAPER_GENERATED`, `PAPER_APPROVED_LOCKED`).
- **Module 5 (`OfflineProvisioningService`)**: Generated `GeneratedPaper` compositions and fingerprints feed directly into per-centre offline package provisioning.
- **Module 6 (`AlertAndEvidenceManager`)**: Emits `admin_policy_bypass_attempt` if anyone attempts to regenerate or replace an already-approved paper.
