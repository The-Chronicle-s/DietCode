# Ghost Paper — Final Project Architecture

```
[React + Vite Frontend (frontend/)] ──(In-Memory Bearer JWT)──▶ [Local API Bridge (api/server.py)]
                                                                       │
                                                                       ▼
                                                        [M1: SecurityGateway (WAF/IDS/RateLimit)]
                                                                       │
                                                                       ▼
                                                        [M10: GhostZeroOrchestrator]
  ┌──────────────────────────┬──────────────────────────┬──────────────┴─────────────────────────┐
  ▼                          ▼                          ▼                                        ▼
[M2: Auth & RBAC]    [M3 & M4: DB + KMS]       [M5 & M7: Offline + Gen]              [M6, M8, M9: SOC & Forensics]
- Scrypt/Argon2id    - Envelope AES-256-GCM    - 3,000 Q / 10 Topics / 40 Setters    - 12-Rule + Z-Score Threat Engine
- TOTP MFA           - Ed25519 Signatures      - 500 Unique 90-Q Papers (<=0.5 gap)  - Multi-Layer Leak Attribution
- 3-of-5 Quorum      - Encrypted Backups       - 148B Signed Offline Auth            - GHOST COMMAND Audit & Checkpoints
                                               - GHOST ZERO Passport & Shamir 3/5    - Cryptographic Data Passport Mirror
```
