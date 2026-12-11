# Ghost Paper — Module 1: Network & Internet Security Architecture

## 1. Network Security Architecture

Ghost Paper enforces defense-in-depth across four isolated network tiers without altering the core examination architecture (3,000 encrypted questions, 500 centres, 100 offline centres, 3-of-5 trustee release, and forensic leak investigation):

```
[Internet / 400 Online Centres / 100 Offline Sync Centres / Trustees / Setters]
        │  TLS 1.3 + Cloudflare WAF & DDoS (External Deployment)
        ▼
┌───────────────────────────────────────────────────────────────────┐
│ dmz_edge: Nginx API Gateway (TLS 1.3 only, HSTS, conn/req limits) │
└───────┬───────────────────────────────────────────────────────────┘
        │  Internal HTTP (app_net)
        ▼
┌───────────────────────────────────────────────────────────────────┐
│ app_net (internal: true): FastAPI + GhostPaperSecurityMiddleware  │
│   ├── WAF/IDS Inspector (SQLi, XSS, SSRF, scanner, auth-header)   │
│   ├── Sliding-Window Rate Limiter & Brute-Force Lockout (Redis)   │
│   └── SecurityEventLogger (JSON, question/key/token redacted)     │
└───────┬───────────────────────────────┬───────────────────────────┘
        │ data_net (internal: true)     │ kms_net (internal: true)
        ▼                               ▼
┌───────────────────────┐       ┌───────────────────────────────────┐
│ PostgreSQL (No public │       │ KMS / 3-of-5 Trustee Key Service  │
│ ports; encrypted data)│       │ (No public ports; isolated net)   │
└───────────────────────┘       └───────────────────────────────────┘
```

## 2. Implemented Controls vs. External Deployment Configuration

| Control | Status | Implementation / Artifact |
| :--- | :--- | :--- |
| API Rate Limiting | **Implemented locally** | [rate_limiter.py](file:///Users/punithm/desktop/HACK/network_security/rate_limiter.py) (`InMemoryRateLimiter`, `RedisRateLimiter`) |
| Brute-Force Protection | **Implemented locally** | [rate_limiter.py](file:///Users/punithm/desktop/HACK/network_security/rate_limiter.py) & [middleware.py](file:///Users/punithm/desktop/HACK/network_security/middleware.py) |
| Application WAF / IDS | **Implemented locally** | [waf_ids.py](file:///Users/punithm/desktop/HACK/network_security/waf_ids.py) (`WAFIDSInspector`) |
| Secure API Gateway Middleware | **Implemented locally** | [middleware.py](file:///Users/punithm/desktop/HACK/network_security/middleware.py) (`GhostPaperSecurityMiddleware`) |
| Security Event Logging & Redaction | **Implemented locally** | [security_logger.py](file:///Users/punithm/desktop/HACK/network_security/security_logger.py) (`SecurityEventLogger`) |
| TLS 1.3 Enforcement | **Config + Local Test** | [ghostpaper-gateway.conf](file:///Users/punithm/desktop/HACK/infra/nginx/ghostpaper-gateway.conf) + `test_tls_1_3_local_handshake` |
| Network Segmentation | **Config Template** | [docker-compose.network.yml](file:///Users/punithm/desktop/HACK/infra/docker/docker-compose.network.yml) (`internal: true` nets) |
| Host Firewall | **Deployment Template** | [ufw-nftables.sh](file:///Users/punithm/desktop/HACK/infra/firewall/ufw-nftables.sh) (requires host/OS activation) |
| Cloudflare WAF & DDoS | **Deployment Template** | [waf-ddos-rules.json](file:///Users/punithm/desktop/HACK/infra/cloudflare/waf-ddos-rules.json) (requires Cloudflare account) |

## 3. DDoS Protection Strategy

1. **Edge Layer (External — Cloudflare):** Managed HTTP DDoS ruleset (`high` sensitivity), edge rate limiting on `/api/v1/auth` and `/api/`, and Under-Attack Mode toggleable during scheduled paper release at time `T`.
2. **Gateway Layer (Nginx):** Connection limits (`limit_conn gp_conn_limit 20`), short header/body/keepalive timeouts (`10s`–`15s`) to mitigate Slowloris, `client_max_body_size 1m`, and `limit_req` burst controls.
3. **Application Layer (Middleware):** Sliding-window per-IP rate buckets (`auth`: 10/min, `release`: 30/min, `default`: 60/min) preserving burst capacity for the 100 offline centres syncing packages.

## 4. Integration Instructions for Other Ghost Paper Modules

1. **FastAPI Backend Module:**
   ```python
   from fastapi import FastAPI
   from network_security import GhostPaperSecurityMiddleware, SecurityConfig

   app = FastAPI()
   config = SecurityConfig(redis_url="redis://redis:6379/0")
   app.add_middleware(GhostPaperSecurityMiddleware, config=config, trust_proxy_headers=True)
   ```
2. **Authentication & Trustee Module:**
   - Call `gateway.record_auth_outcome(client_ip, success=False, subject="login")` on failed login or trustee key-share verification, and `success=True` on valid authentication.
   - Continue enforcing 3-of-5 trustee quorum and JWT/session verification inside the Auth module; the gateway only enforces header presence and rate/brute-force limits.
   - Admin routes (`/admin`, `/api/v1/admin`) must only be reached with both a valid `Authorization: Bearer ...` header and `X-Admin-MFA-Verified: true` (set after MFA verification).
3. **Database & KMS Modules:**
   - Attach PostgreSQL only to `data_net` and the KMS/key-share service only to `kms_net` (`internal: true`). Never publish `5432`, `6379`, or `8443` to host ports.
4. **Offline Examination Centres (100 Centres):**
   - Use `/api/v1/centres/offline-sync` and `/api/v1/centres/package` with centre Bearer tokens; these routes are permitted through the gateway under the `release` rate-limit bucket.
