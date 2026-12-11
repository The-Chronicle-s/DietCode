# Ghost Paper — Merkle Tree Commitments & 3-of-5 Export Gate

## 1. Merkle Tree Commitments ([merkle.py](file:///Users/punithm/desktop/HACK/secure_workflow/merkle.py))
- Canonicalizes each centre assignment (`centre_id`, `paper_id`, `session_id`, `policy_version`, `question_ids`, `option_perm_commitments`).
- Uses domain separation: leaf `SHA-256(0x00 || canonical_bytes)` and internal node `SHA-256(0x01 || left || right)`.
- Signs the 32-byte Merkle root with Ed25519 via Module 4 `AdvancedKMSProvider` and records an audit event in Module 9 `GhostCommandEngine`.
- `simulate_insider_tamper(centre_id)` mutates a temporary copy of one `question_id` and verifies against the original root, returning `HASH MISMATCH` without altering committed papers.

## 2. Three-of-Five Export Gate ([approval_gate.py](file:///Users/punithm/desktop/HACK/secure_workflow/approval_gate.py))
- Requires 3 distinct MFA-verified trustee Ed25519-signed approvals bound to `(centre_id, paper_id, merkle_root)` before `decrypt_approved_paper(...)` decrypts and permutes the 90 questions.
