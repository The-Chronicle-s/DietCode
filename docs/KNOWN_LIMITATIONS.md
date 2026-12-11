# Ghost Paper — Known Limitations & Production Gaps

1. **Software Simulations vs. Real Hardware:** `LocalDevKMSProvider`, `SimulatedTPM2Provider`, `SimulatedSecureBootVerifier`, `SimulatedTEEAttestationProvider`, `SimulatedTrustedClock`, and `SimulatedThresholdKeyService` (which reconstructs the Shamir 3-of-5 key in server memory) are research/test simulations, **not** real HSM/TPM/TEE hardware.
2. **Local HTTP Bridge & Storage:** `api/server.py` (`ThreadingHTTPServer`) and `sqlite3` are for local demonstration/testing only. Production requires ASGI/FastAPI behind Nginx TLS 1.3 + Cloudflare WAF, PostgreSQL 16+ with RLS ([003_data_protection_rls.sql](file:///Users/punithm/desktop/HACK/infra/db/003_data_protection_rls.sql)), Redis, and WORM checkpoint replication.
3. **Browser Token Transport:** React holds Bearer tokens in memory (cleared on page reload); production should use `HttpOnly; Secure; SameSite=Strict` cookies.
4. **Fairness Calibration:** The `<= 0.5`-mark fairness target is verified on synthetic calibrated p-values; real examination fairness requires validated pilot calibration data.
5. **Analog / Physical Leakage:** No cryptographic or software system can prevent physical screen photography once an examination paper is legitimately decrypted and displayed.
