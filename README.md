# BLACK BOX — Zero-Trust Examination Security Platform

**BLACK BOX** is a full-stack cryptographic examination security platform built to protect question banks, transit channels, exam centre servers, and student CBT terminals against insider leaks, network interception, premature decryption, and endpoint tampering.

---

## Key Capabilities

1. **Black Box Vault & Balanced Paper Generation (`BLACK BOX`)**
   - AES-256-GCM encrypted question bank ingestion with CSV schema & distribution validation.
   - Multi-party Trustee Seed Ceremony (`commit` / `reveal` / `lock`) and balanced paper generation (`Paper A` primary + `Paper B` backup).
   - Pre-authorization gate (`PREAUTH-BATCH-A`) + exam countdown timer (`Exam is in 10 Minutes`) that automatically generates and dispatches Paper A to centres.

2. **Three-Portal Architecture**
   - **Central Authority (`/central`):**
     - **COMMAND CENTER:** Live incident correlation (`CORR_OFFLINE_CENTRE_ATTACK`, `CORR_REPEATED_ATTACK`, `CORR_TRUSTEE_ABUSE`, `CORR_EXTERNAL_ATTACK_ARENA`), hash-chained audit verification, and centre-level monitoring.
     - **PAPER TRACKER:** Real-time centre access & integrity alerts with Ed25519-signed telemetry and investigation workflow.
     - **BLACK BOX:** Vault encryption, seed ceremony, paper generation, and scheduled auto-dispatch.
     - **TRUSTEE APPROVAL:** 3-of-5 independent trustee quorum gate.
     - **SECURITY INSPECTOR:**
       - `1. HQ & RAM`: Multi-party entropy, Split-Brain DB (`Store A` / `Store B`), decoy shards, and honeyfile tripwire.
       - `2. Transit & Lock`: Multi-Path Split Delivery across 3 ports (`:443 HTTPS`, `:8443 mTLS`, `:9443 Out-of-Band Key`), `422` single-port sniff protection, `423` Time-Lock, rolling 15s anti-replay tokens, Ed25519 manifest verification, and P-256 ECDH forward-secrecy handshake.
       - `3. Centre & Paper B`: Centre credentials gate, Paper A delivery error simulation, Paper B fallback authorization/unlock, and Merkle inclusion proofs.
       - `4. Malicious Activity`: Real-time feed of external red-team probes.
     - **AI MONITOR:** Continuous 4-second process surveillance scoring system risk (`0–100`), monitoring 5 core pipeline processes, and surfacing actionable anomaly assessments.
   - **Centre Server (`/centre`):**
     - Centre operator credential gate (`CTR-001`..`CTR-500`), 3-key Shamir unlock required before enabling student access, and Paper A failure → emergency Paper B activation.
   - **Student CBT (`/student`):**
     - Single-question-at-a-time streaming, kiosk lockdown deterrents, per-student HMAC permutation, and RAM wipe on completion.

3. **Standalone Red-Team Attack Arena (`http://localhost:5174/attack-arena.html`)**
   - Independent dark-mode attack console executing 4 multi-step attacks in **Standard** (`Pre-Breach Defense Active`) or **Force Chain Break** (`Poisoned / Half-Data Trap`) modes, including zero-width Unicode canary watermark decoding (`\u200B`, `\u200C`, `\u200D`) and live cross-site notifications to Command Center, AI Monitor, and Security Inspector.

---

## Project Structure

```text
├── api/                    # Python HTTP API bridge & SSE live event server (port 8000)
├── auth_access/            # RBAC, MFA/TOTP, session management
├── crypto_security/        # AES-256-GCM, Ed25519, KMS, Shamir threshold crypto
├── data_protection/        # Encrypted repository & backup protection
├── hardware_security/      # TPM2 / Secure Boot / TEE / offline centre simulation
├── insider_threat/         # Collusion & anomaly detection
├── leak_forensics/         # Watermark & leak intelligence
├── network_security/       # Rate limiter, WAF/IDS, security logging
├── paper_generation/       # Balanced paper selector & validator
├── penetration_testing/    # Automated security test suite
├── secure_workflow/        # Seed ceremony, split vault, dispatch, Merkle, Paper Tracker, CBT
├── security_monitoring/    # Hash-chained audit log & incident correlator
├── security_suite/         # Node.js built-in crypto 4-stage engine & Attack Arena backend
├── frontend/               # React + Vite web app (port 5173) & standalone Attack Arena (port 5174)
└── tests/                  # Python backend & Node/Playwright frontend tests
```

---

## Running Locally

### 1. Start the Backend API Server (Port `8000`)
```bash
GP_DEV_BYPASS_LOGIN=1 python3 -m api.server
```

### 2. Start the Main Web App (Port `5173`)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

### 3. Start the Standalone Red-Team Attack Arena (Port `5174`)
```bash
cd frontend
npx vite --config vite.arena.config.js --port 5174
```
Open `http://localhost:5174/attack-arena.html` in your browser.

---

## Verification & Tests

```bash
# Frontend production build & client security unit test
cd frontend && npm run build && node --test tests/client_security.test.mjs
```
