# Ghost Paper — Production Readiness Checklist

## 1. Mandatory Pre-Production Actions

1. **Cryptography & Secrets**:
   - Install `cryptography` and `argon2-cffi` in the backend container image.
   - Replace `LocalDevKMSProvider` with `ProductionHSMKMSAdapter` backed by an external HSM/cloud KMS on `kms_net` (`internal: true`).
   - Inject `TOKEN_SIGNING_KEY` (>= 32 bytes) from secret management, never from source code.
2. **Database & Cache**:
   - Deploy PostgreSQL 16+ on `data_net` (`internal: true`) with [postgresql.conf](file:///Users/punithm/desktop/HACK/infra/db/postgresql.conf), [pg_hba.conf](file:///Users/punithm/desktop/HACK/infra/db/pg_hba.conf), [002_auth_rbac_schema.sql](file:///Users/punithm/desktop/HACK/infra/db/002_auth_rbac_schema.sql), and [003_data_protection_rls.sql](file:///Users/punithm/desktop/HACK/infra/db/003_data_protection_rls.sql).
   - Deploy Redis 7+ on `app_net` (`internal: true`) and configure `redis_url` for distributed rate limiting and session/token revocation.
   - Replicate Ghost Command `SignedCheckpoint` records to external WORM storage (e.g., S3 Object Lock).
3. **Network & Edge**:
   - Deploy Nginx TLS 1.3 gateway ([ghostpaper-gateway.conf](file:///Users/punithm/desktop/HACK/infra/nginx/ghostpaper-gateway.conf)), Docker network segmentation ([docker-compose.network.yml](file:///Users/punithm/desktop/HACK/infra/docker/docker-compose.network.yml)), host firewall ([ufw-nftables.sh](file:///Users/punithm/desktop/HACK/infra/firewall/ufw-nftables.sh)), and Cloudflare WAF/DDoS ([waf-ddos-rules.json](file:///Users/punithm/desktop/HACK/infra/cloudflare/waf-ddos-rules.json)).
4. **Offline Centre Hardware & Calibration**:
   - Replace simulated TPM/Boot/TEE/Clock providers with real TPM 2.0 (`tpm2-tss`), UEFI Secure Boot, TEE attestation, and hardware RTC/GNSS/Roughtime.
   - Populate `QuestionMetadata.calibrated_p_value` from validated pilot testing before final paper approval.

## 2. Readiness Verdict

- **Backend Application & Security Logic (Modules 1–9):** Integrated, verified end-to-end, and passing all automated unit, penetration, and concurrency tests.
- **Production Infrastructure:** **Ready for staging/deployment** once the external infrastructure, HSM/TPM hardware, PostgreSQL/Redis, and pilot calibration prerequisites above are provisioned.
