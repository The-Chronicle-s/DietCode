# Ghost Paper — API Bridge Security Audit

## 1. Scope & Honesty Notice
Audited [api/server.py](file:///Users/punithm/desktop/HACK/api/server.py) (`ThreadingHTTPServer` local API bridge). This stdlib HTTP bridge is **for local development and integration testing only** and is **not** production-ready (production requires ASGI/FastAPI behind Nginx TLS 1.3 + Cloudflare WAF + PostgreSQL + Redis).

## 2. Confirmed & Fixed Vulnerabilities

| ID | Issue | Severity | Impact | Fix & Regression Test |
| :--- | :--- | :---: | :--- | :--- |
| `API-01` | Wildcard CORS fallback (`Access-Control-Allow-Origin: *`) | MEDIUM | Any browser origin could read API responses | Replaced with strict origin allowlist (`http://127.0.0.1:5173`, `http://localhost:5173` or `GP_CORS_ORIGIN`); verified in `test_01_cors_disallows_untrusted_origins_and_never_wildcard` |
| `API-02` | Unbounded `rfile.read(content_len)` before gateway check | HIGH | Large `Content-Length` could exhaust memory before `SecurityGateway` blocked it | Enforced integer/non-negative/max-body (`1 MiB`) bounds check (`413`) before reading socket; verified in `test_02_oversized_malformed_json_and_method_abuse_blocked` |
| `API-03` | `KeyError` / unhandled exception error disclosure & missing `TRACE` handler | LOW | Raw exception text or unlogged `TRACE` | Normalized `KeyError` -> `404` generic message, catch-all `500` generic message, routed `do_TRACE` through `SecurityGateway` (`405`) |

## 3. Verified Controls
- Unauthenticated access (`401`), forged `X-Admin-MFA-Verified: true` (`403`), refresh-token replay (`401`), concurrent refresh race (1 succeeds / 1 rejected), malformed JSON (`400`), and HTTP rate limiting (`429`) all verified in [test_security_phase3.py](file:///Users/punithm/desktop/HACK/tests/test_security_phase3.py).
- Default server bind is `127.0.0.1` (loopback only) to prevent accidental public exposure.
