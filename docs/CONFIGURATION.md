# GHOST PAPER — Configuration & Credentials Guide

This document lists the environment variables required or supported by the GHOST PAPER API server ([server.py](file:///Users/punithm/desktop/HACK/api/server.py)). Never commit real production secrets to source control.

| Variable | Required | Purpose & Where to Configure |
|---|---|---|
| `GP_DATA_DIR` | No (defaults to `./.ghostpaper_data`) | Directory for SQLite persistence (`workflow_state.db`, `ghost_command_audit.db`). Configure in deployment environment. |
| `GP_API_PORT` | No (defaults to `8000`) | Listening port for the Python API bridge. |
| `GP_TRUSTEE_CODE_1` .. `GP_TRUSTEE_CODE_5` | Recommended for production | Unique approval codes for the 5 registered trustees (`u-tr-1`..`u-tr-5`). Obtain from each trustee's secure provisioning ceremony; if omitted on first boot, the server generates random codes and stores only their SHA-256 hashes in `workflow_state.db`. |
| `GP_DEV_BYPASS_LOGIN` | Local dev only (`0` in prod) | Set to `1` only in local development to enable `/api/v1/auth/dev-auto-login` and `/api/v1/workflow/demo-ceremony`. Must remain unset/`0` in production. |
| `GP_PRINT_DEV_SECRETS` | Local dev only (`0` in prod) | Set to `1` only in local development if you need startup logs to print demo TOTP / generated trustee codes. Must remain unset/`0` in production so secrets are never logged. |

## Production Limitations (Simulated Components)

1. **Hardware Security (TPM / Secure Boot / TEE / HW-ID)**: Implemented via simulated providers (`SimulatedTPM2Provider`, `SimulatedSecureBootVerifier`, `SimulatedTEEAttestationProvider`) and software `HW-CTR-001` binding. Real hardware attestation requires platform-specific TPM2/SGX/Nitro SDK integration.
2. **Centre Network Transport**: `CentreDispatchService` uses a local database-backed simulation adapter rather than physical WAN/satellite links to 500 remote exam centres.
3. **Demo Identity Provisioning**: Local demo accounts (`admin_1`, `auditor_1`, `setter_1`, `centre_1`, `trustee_1..5`) are seeded in `GhostPaperAPIRuntime` for local evaluation; production deployments must replace this with an external IdP / SSO and HSM-backed KMS.
