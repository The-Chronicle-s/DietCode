# Ghost Paper — Frontend Security Audit

## 1. Confirmed & Fixed Vulnerabilities

| ID | Component | Issue | Severity | Fix & Regression Test |
| :--- | :--- | :--- | :---: | :--- |
| `FE-01` | [client.js](file:///Users/punithm/desktop/HACK/frontend/src/api/client.js) | Concurrent `401` responses triggered parallel `tryRefresh()` calls with the same rotated refresh token, causing the second call to fail and log out a valid user | MEDIUM | Added single-flight `_refreshPromise` lock so concurrent `401`s share one refresh request; verified in [client_security.test.mjs](file:///Users/punithm/desktop/HACK/frontend/tests/client_security.test.mjs) |

## 2. Verified Frontend Security Controls
- **XSS & Unsafe DOM Sinks**: Static scan of `frontend/src/` confirmed **zero** uses of `dangerouslySetInnerHTML`, `innerHTML`, `eval()`, `localStorage`, or `sessionStorage`. All API strings render through React JSX auto-escaping.
- **Token & Secret Hygiene**: Access and refresh tokens are held strictly in React memory (`GhostPaperClient`). Passwords, private keys, plaintext questions, and Shamir secret shares are never stored in browser storage or returned to the browser.
- **RBAC Enforcement**: `Layout.jsx` hides unauthorized navigation items for UX, while every backend endpoint independently enforces server-side RBAC (`401`/`403`) verified in [test_frontend_api.py](file:///Users/punithm/desktop/HACK/tests/test_frontend_api.py) and [test_security_phase3.py](file:///Users/punithm/desktop/HACK/tests/test_security_phase3.py).

## 3. Remaining Frontend Risks
- In-memory tokens are cleared on full browser page reload (trade-off for avoiding `localStorage`; production FastAPI + Nginx deployment should move tokens into `HttpOnly; Secure; SameSite=Strict` cookies).
