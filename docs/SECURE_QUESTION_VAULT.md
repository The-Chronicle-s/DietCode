# Ghost Paper — Stage 1: Secure Question Vault

## 1. Split-Vault Architecture ([split_vault.py](file:///Users/punithm/desktop/HACK/secure_workflow/split_vault.py))
- **Blind Selection Index (`BlindQuestionIndexEntry`)**: Stores only `(question_id, topic, setter_id, difficulty, marks, approved)`. Contains zero plaintext questions, options, answers, or explanations.
- **Encrypted Content Vault (`EncryptedQuestionRecord`)**: Encrypts `{question_text, option_A..D, correct_option, explanation}` using AES-256-GCM via Module 4's `AdvancedKMSProvider` (`generate_data_key` / `unwrap_data_key`), unique 12-byte nonces enforced by `NonceGuard`, and domain-separated AAD `vault-q:{question_id}:v1`.
- **Validation**: Enforces 3,000 questions, 10 topics × 300, 40 setters × 75, difficulty `1..5`, 4 non-empty options, `correct_option` in `{A,B,C,D}`, `marks == 1`, and unique `question_id`s.
- **Vault Fingerprint**: Deterministic SHA-256 commitment over sorted canonical records.
- **Memory Cleanup Note**: Parsed upload lists are cleared (`records.clear()`) after encryption; Python does not guarantee physical RAM zeroization.
