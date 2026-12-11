# Ghost Paper — Stage 2: Trustee Seed Ceremony

## 1. Commit-Reveal Protocol ([seed_ceremony.py](file:///Users/punithm/desktop/HACK/secure_workflow/seed_ceremony.py))
- **Protocol Distinction**: Uses a SHA-256 commit-reveal ceremony (`SHA-256(session_id | session_nonce | trustee_id | secret_hex)`), **not** a Verifiable Random Function (VRF), and is separate from Module 10's Shamir Secret Sharing research simulation.
- **Controls**: Requires MFA-verified `TRUSTEE` roles via Module 2 `AccessController`, enforces request nonce anti-replay, rejects duplicate trustee commits/reveals, requires `>= 3` distinct valid reveals, derives `derived_seed = SHA-256(session_id | session_nonce | sorted_reveals)`, locks the seed before generation, and never logs or returns trustee secrets.
