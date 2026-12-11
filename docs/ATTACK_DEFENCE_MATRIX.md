# Ghost Paper — Attack vs. Defence Matrix

| Attack Scenario | Attacker Action | Enforcing Component | Observed Outcome |
| :--- | :--- | :--- | :--- |
| **1. Cross-Centre Paper Access** | `CTR-001` requests `CTR-002`'s encrypted package | Module 2 `AccessController.authorize_centre_paper_access` | **BLOCKED (`403 AuthorizationError`)** |
| **2. Early Release (`< T`)** | Offline release attempted 15m before `T` | Module 5/10 `SecureExecutionSimulator` + `PaperReleaseState` | **BLOCKED (`HardwareSecurityError`)** |
| **3. Two-Share Key Reconstruction** | Submit 2 of 5 Shamir shares | GHOST ZERO `SimulatedThresholdKeyService` | **BLOCKED (`CryptoSecurityError`)** |
| **4. Passport Event Tampering** | Modify `policy_result` in Passport event #2 | GHOST ZERO `CryptographicDataPassport` (SHA-256 + Ed25519) | **DETECTED (`verified=False`)** |
| **5. Failed TEE Attestation** | Offline release on `DEV-BAD-TEE` | Module 5 `DeviceRegistry` + `SecureExecutionSimulator` | **BLOCKED (`HardwareSecurityError`)** |
| **6. Simulated Paper Leak** | Upload 15-question leak to Ghost Forensics | Module 8 `ForensicInvestigationEngine` + Module 6 | **DETECTED & ATTRIBUTED (`STRONG_MATCH`)** |
| **Forged Admin MFA Header** | Setter sends `X-Admin-MFA-Verified: true` | Module 2 `AccessController.authorize_admin_operation` | **BLOCKED (`403`)** |
| **SQLi / Path Traversal / SSRF** | Malicious HTTP payloads on `/api/v1/*` | Module 1 `SecurityGateway` (`WAFIDSInspector`) | **BLOCKED (`403`)** |
