# Ghost Paper — Browser & End-to-End Test Results

## 1. Playwright Real-Browser Automation (`frontend/tests/e2e_browser.test.mjs`)
- **Environment:** Playwright (`chromium-1243` headless Chromium) running against live `api/server.py` (`127.0.0.1:8000`) and live Vite React frontend (`127.0.0.1:5173`).
- **Result:** **2/2 Node tests passed (`15.45s`)** (`client_security.test.mjs` + `e2e_browser.test.mjs`, `12987ms` for full browser E2E).

### Verified Browser Scenarios
1. Login and logout (`setter_1`, `auditor_1`, `admin_1`, `trustee_1..3` with real TOTP MFA).
2. Role-based navigation (`setter_1` sees only `PAPER VAULT`; `admin_1` sees all 5 screens).
3. Navigation across all 5 screens (`GHOST COMMAND`, `PAPER VAULT`, `TRUSTEE CONTROL`, `GHOST ZERO`, `GHOST FORENSICS`).
4. Paper A and Paper B generation + `Approve & Lock` in `PAPER VAULT`.
5. 3-of-5 distinct trustee approvals + duplicate approval rejection (`403` error banner).
6. GHOST ZERO lifecycle & Confidential Computing gate (`DEV-CTR-001` -> `ALLOWED`).
7. Failed device attestation (`DEV-BAD-TEE` -> rejected in UI).
8. Early release rejection (`mode: early` -> rejected in UI).
9. Cryptographic Data Passport verification (`CHAIN & ED25519 VERIFIED`).
10. Leak investigation in `GHOST FORENSICS` (`EVIDENCE INTEGRITY VERIFIED`).
11. Session end / logout returning to login view.
12. Responsive desktop (`1280x800`) and mobile (`375x812`, zero horizontal overflow) layouts.
