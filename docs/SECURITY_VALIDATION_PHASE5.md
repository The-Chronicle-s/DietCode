# Ghost Paper — Security Validation (Phase 5)

## 1. Plaintext Isolation & RBAC
- `BlindSelectionIndex` and `/api/v1/workflow/status` / `/api/v1/vault/overview` never return question plaintext, options, answers, or keys.
- Decrypted paper export (`/api/v1/workflow/export/decrypt`) is enforced server-side by `PaperApprovalGate` (requires 3 distinct MFA-verified trustee signatures bound to `(centre_id, paper_id, merkle_root)`).

## 2. Remaining Limitations
- Local storage uses in-memory `SplitQuestionVault` / `sqlite3` audit logs and `LocalDevKMSProvider`; production requires PostgreSQL 16+ persistence on `data_net` and external HSM/KMS on `kms_net`.
- Python does not guarantee physical RAM zeroization of cleared upload buffers.
- Local demo helpers (`/api/v1/workflow/demo-ceremony`, `/api/v1/workflow/demo-export-quorum`) are strictly gated behind `GP_DEV_BYPASS_LOGIN=1` and disabled in default/production mode.
