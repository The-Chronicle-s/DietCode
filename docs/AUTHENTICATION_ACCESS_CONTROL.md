# Ghost Paper — Module 2: Authentication & Access Control

## 1. Overview & Zero Trust Principles

Module 2 implements server-side authentication, TOTP multi-factor authentication (MFA), session/token lifecycle management, least-privilege Role-Based Access Control (RBAC), and object-level authorization for Ghost Paper. Client-supplied roles, centre IDs, trustee identities, and `X-Admin-MFA-Verified` headers are **never trusted**; all identity and authorization state is verified server-side.

## 2. Role & Permission Matrix

| Role | Granted Permissions | Explicit Restrictions |
| :--- | :--- | :--- |
| `setter` | `question:read_own`, `question:write_own` | Object-level ownership check (`user_id == question_owner_id`); cannot read other setters' questions or exam papers. |
| `trustee` | `paper:approve_release` | Requires server-verified TOTP MFA; distinct trustee identity; duplicate approvals rejected; 3-of-5 quorum enforced. |
| `admin` | `system:manage` | Requires server-verified TOTP MFA; **cannot** approve paper release, bypass 3-of-5 quorum, bypass time `T`, or access centre papers. |
| `centre` | `centre:fetch_assigned_paper`, `centre:offline_sync` | Bound to `centre_id`, `assigned_paper_id`, `expires_at`, unique `nonce`, and monotonic `counter`. Cannot access other centres' papers. |
| `auditor` | `audit:read` | Read-only audit access; cannot modify or read examination questions or system configuration. |

## 3. Cryptographic & Session Controls

- **Password Hashing ([crypto.py](file:///Users/punithm/desktop/HACK/auth_access/crypto.py))**: Uses `Argon2id` (`argon2-cffi`) when installed in the runtime environment, with a memory-hard `hashlib.scrypt` (`N=16384, r=8, p=1`, 16-byte random salt, constant-time `hmac.compare_digest`) fallback when `argon2-cffi` is not installed.
- **MFA ([crypto.py](file:///Users/punithm/desktop/HACK/auth_access/crypto.py))**: RFC 6238 TOTP (`TOTPVerifier`) mandatory for `trustee` and `admin` roles at login.
- **Tokens & Sessions ([crypto.py](file:///Users/punithm/desktop/HACK/auth_access/crypto.py), [store.py](file:///Users/punithm/desktop/HACK/auth_access/store.py), [service.py](file:///Users/punithm/desktop/HACK/auth_access/service.py))**:
  - HMAC-SHA256 signed JWT-format `access` and `refresh` tokens with `jti`, `sid`, `sub`, `role`, `typ`, `mfa`, `iat`, `exp`, and `cid` (for centres).
  - Refresh token rotation revokes the previous refresh `jti` on use.
  - Session revocation immediately invalidates active access and refresh tokens via `AuthStateStore` (supports Redis `gp:sess:*` and `gp:revoked:*` keys when `redis_url` is configured).

## 4. Database Schema Migration

- PostgreSQL schema for users, sessions, revoked token `jti`s, centre credential bindings, paper release policies, trustee approvals, and auth audit logs is provided in [002_auth_rbac_schema.sql](file:///Users/punithm/desktop/HACK/infra/db/002_auth_rbac_schema.sql) (deployed on internal `data_net` only).

## 5. Integration with Module 1

1. **Shared Gateway & Brute-Force Protection**: `AuthService` accepts Module 1's `SecurityGateway` and reports every authentication failure/success via `gateway.record_auth_outcome(client_ip, success=...)` and checks `gateway.rate_limiter.is_locked_out(client_ip, subject="login")`. No duplicate WAF or rate limiter is created.
2. **Untrusted MFA Header**: Even if a client sends `X-Admin-MFA-Verified: true` through Module 1's `GhostPaperSecurityMiddleware`, `AccessController.authorize_admin_operation` ignores the HTTP header and requires `claims.mfa_verified == True` and `session.mfa_verified == True` established during server-side TOTP login.
3. **Audit & Redaction**: Authentication and authorization events are emitted to both `AuthStateStore` and `gateway.logger.log_event(...)` with zero plaintext question or secret exposure.

## 6. Remaining Risks & Production Recommendations

- Install `argon2-cffi` in the production container image so `PasswordHasher` uses Argon2id rather than the `scrypt` fallback.
- Provide a high-entropy `TOKEN_SIGNING_KEY` (>= 32 bytes) from a secret manager/KMS (or migrate to asymmetric Ed25519/RS256 keys).
- Wire `AuthStateStore` to PostgreSQL (`002_auth_rbac_schema.sql`) and Redis (`redis_url`) in the FastAPI application startup so state persists across worker restarts.
