# Ghost Paper — Frontend API Contract

## 1. Repository Inspection Findings
Modules 1–10 (`network_security`, `auth_access`, `data_protection`, `crypto_security`, `hardware_security`, `insider_threat`, `paper_generation`, `leak_forensics`, `security_monitoring`, `integration`) are implemented as Python library modules without a pre-existing HTTP router.
To connect the React frontend without modifying Modules 1–10, [api/server.py](file:///Users/punithm/desktop/HACK/api/server.py) provides a thin HTTP/JSON bridge wrapping `SecurityGateway` (Module 1) and `GhostZeroOrchestrator` (Module 10).

## 2. Authentication & Session Handling
- **Method:** Short-lived Bearer access token + refresh token rotation (`/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`, `/api/v1/auth/me`).
- **HttpOnly Cookies:** Not currently implemented by the local stdlib `ThreadingHTTPServer` bridge; tokens are held in React memory (never persisted in `localStorage` or `sessionStorage`, and passwords/keys/shares are never stored in browser storage).

## 3. Endpoints

| Method & Path | Roles | Request | Response Summary |
| :--- | :--- | :--- | :--- |
| `GET /health` | Public | — | `{status, mode, hardware_simulation, external_waf_active, postgres_rls_active}` |
| `POST /api/v1/auth/login` | Public | `{username, password, mfa_code?}` | `{session_id, access_token, refresh_token, role, mfa_verified, user_id, centre_id}` |
| `POST /api/v1/auth/refresh` | Auth | `{refresh_token}` | `{session_id, access_token, refresh_token, role, mfa_verified}` |
| `POST /api/v1/auth/logout` | Auth | — | `{revoked, user_id}` |
| `GET /api/v1/auth/me` | Auth | — | `{user_id, role, mfa_verified, centre_id, session_id}` |
| `GET /api/v1/command/overview` | `auditor`, MFA `admin` | — | `{audit_verification, incident_summary, incidents, events, paper_stats, gateway_stats}` |
| `POST /api/v1/command/incidents/{id}/status` | `auditor`, MFA `admin` | `{status, notes}` | Updated `SecurityIncident` |
| `GET /api/v1/vault/overview` | `admin`, `setter`, `auditor` | — | `{question_bank, papers, total_generated, fairness_reports}` (no plaintext questions) |
| `POST /api/v1/vault/generate` | MFA `admin` | `{paper_type, centre_count}` | `{generated_count, paper_type, sample_paper_id, sample_fingerprint, fairness_report}` |
| `POST /api/v1/vault/approve` | MFA `admin` | `{paper_id}` | `{paper_id, approved, fingerprint_sha256}` |
| `GET /api/v1/trustees/status` | `admin`, `trustee`, `auditor` | `?paper_id=` | `{paper_id, required_approvals, current_approvals, quorum_met, trustees, threshold_simulation_notice}` |
| `POST /api/v1/trustees/approve` | MFA `trustee` | `{paper_id}` | `{paper_id, trustee_id, key_version, current_approvals, quorum_met}` |
| `POST /api/v1/trustees/threshold-demo` | MFA `admin`/`trustee` | `{paper_id, share_indices}` | `{paper_id, reconstructed_verified, shares_used, simulation_notice}` |
| `GET /api/v1/ghost-zero/lifecycle` | MFA `admin`, `auditor` | `?paper_id=` | `{paper_id, passport_events, passport_verified, passport_reason, simulation_notice}` |
| `POST /api/v1/ghost-zero/simulate-gate` | MFA `admin`, `auditor` | `{paper_id, device_id, centre_id, mode}` | `SimulatedExecutionReport` (`simulation_notice`, `checks_passed`) |
| `POST /api/v1/forensics/investigate` | MFA `admin`, `auditor` | `{filename, items, source_description}` | `ForensicReport` (12 sections) |
| `GET /api/v1/forensics/reports` | MFA `admin`, `auditor` | — | `{reports}` |

## 4. Missing / Production-Pending Integrations
- **Live PostgreSQL RLS & Redis**: Local bridge runs in-process with `sqlite3` and in-memory `AuthStateStore`; production requires PostgreSQL 16+ and Redis.
- **Real Hardware TPM/TEE/HSM**: Device attestation and Shamir threshold reconstruction are explicitly labelled software simulations.
- **HttpOnly Cookie Transport**: Production FastAPI + Nginx deployment should wrap access/refresh tokens in `HttpOnly; Secure; SameSite=Strict` cookies.
