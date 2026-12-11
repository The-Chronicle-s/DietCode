# Ghost Paper — Hackathon Presentation & Live Demo Script (5–7 Minutes)

## 1. Problem Statement (0:00 – 1:00)
High-stakes national examinations distribute identical papers to hundreds of centres, creating a single point of catastrophic compromise: if one centre or insider leaks a paper before exam time `T`, the entire examination is invalidated.

## 2. Existing Security Weaknesses (1:00 – 1:45)
- Shared static PDFs or shared decryption keys across all centres.
- Single-administrator release capability (no multi-party quorum).
- No tamper-evident provenance or forensic attribution when partial/edited leaks surface.
- Internet-isolated (offline) centres relying on local clocks or static passwords.

## 3. Ghost Paper Architecture (1:45 – 2:45)
Modules 1–9 enforce defense-in-depth:
- **M1–M2:** Rate-limiting/WAF gateway (`SecurityGateway`) + Zero Trust RBAC & TOTP MFA (`AccessController`).
- **M3–M4:** AES-256-GCM envelope encryption + Ed25519 signatures (`AdvancedKMSProvider`).
- **M5 & M7:** Metadata-only CSPRNG generation of 500 unique 90-question papers (9/topic, `<=6`/setter, Paper A/B) + 148-byte (`<=200`B) signed offline centre authorisations.
- **M6, M8, M9:** Insider-threat scoring, multi-layer leak forensics, and `GHOST COMMAND` tamper-evident audit chains.

## 4. GHOST ZERO Innovation (2:45 – 3:45)
- **Cryptographic Data Passport:** 8-stage signed provenance chain per paper mirrored into `GHOST COMMAND`.
- **Simulated 3-of-5 Shamir Key Protection:** Research simulation requiring 3 distinct MFA-verified trustee shares.
- **Simulated Confidential Computing:** 8-gate pre-decryption policy verification before offline release.

## 5. Live Attack-vs-Defence Demonstration (3:45 – 6:00)
Run `python3 -m demo.judge_demo` or walk through the 5 React screens:
1. **ATTACK 1 (Cross-Centre IDOR):** Centre 1 attempts to decrypt Centre 2's package → **BLOCKED (`403`)**.
2. **ATTACK 2 (Early Release):** Offline release 15m before `T` → **BLOCKED**.
3. **ATTACK 3 (2-of-5 Shamir):** Reconstruct key with 2 shares → **BLOCKED**.
4. **ATTACK 4 (Passport Tampering):** Alter Passport event #2 → **DETECTED** via SHA-256 + Ed25519.
5. **ATTACK 5 (Failed Attestation):** Release on `DEV-BAD-TEE` → **BLOCKED**.
6. **ATTACK 6 (Leak Investigation):** Upload 15-question leak to `GHOST FORENSICS` → **DETECTED & ATTRIBUTED** (`STRONG_MATCH` to `PAPER_A-CTR-001-v1`).

## 6. Results & Production Limitations (6:00 – 6:45)
- Summarize automated test results and explicitly note simulated hardware/KMS/clock controls vs. production deployment requirements ([KNOWN_LIMITATIONS.md](file:///Users/punithm/desktop/HACK/docs/KNOWN_LIMITATIONS.md)).
