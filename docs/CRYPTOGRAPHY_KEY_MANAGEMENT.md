# Ghost Paper — Module 4: Cryptography & Key Management

## 1. Cryptographic Algorithms & Configurations

| Purpose | Algorithm / Construction | Library / Backing |
| :--- | :--- | :--- |
| Symmetric Authenticated Encryption | **AES-256-GCM** (256-bit key, 96-bit random nonce, 128-bit tag) | `cryptography.AESGCM` when installed; vetted OpenSSL `libcrypto` (`EVP_aes_256_gcm`) locally |
| Digital Signatures | **Ed25519** over domain-separated SHA-256 message framing | OpenSSL `pkeyutl` (`ed25519`) |
| Key Wrapping (Envelope Encryption) | AES-256-GCM wrapping per-record 256-bit DEKs under versioned KEKs | `AdvancedKMSProvider` ([kms.py](file:///Users/punithm/desktop/HACK/crypto_security/kms.py)) |
| Nonce Reuse Prevention | Per-key-version `NonceGuard` tracking | [primitives.py](file:///Users/punithm/desktop/HACK/crypto_security/primitives.py) |

## 2. KMS Architecture (Development vs. Production HSM)

- **`KMSProvider` Contract ([data_protection/kms.py](file:///Users/punithm/desktop/HACK/data_protection/kms.py) & [crypto_security/kms.py](file:///Users/punithm/desktop/HACK/crypto_security/kms.py))**:
  - `AdvancedKMSProvider` implements Module 3's `KMSProvider` interface (`generate_data_key`, `unwrap_data_key`, `rotate_kek`) and adds `revoke_kek`, `recover_kek`, `list_kek_versions`, and Ed25519 signing/verification/revocation.
- **`LocalDevKMSProvider` (Development / Test Only)**:
  - Holds KEKs and signing keys in local process memory for automated testing. **Never** claim or deploy this as a hardware security module (HSM) or production KMS.
- **`ProductionHSMKMSAdapter` (Production Integration Contract)**:
  - Adapter delegating KEK wrapping/unwrapping and rotation to an external HSM / cloud KMS client (AWS KMS, GCP Cloud KMS, or PKCS#11 HSM). Raises `NotImplementedError` if no external client is configured.

## 3. Key Lifecycle Behaviour

1. **Creation & Versioning**: Starts at `kek-v1` (`ACTIVE`); signing keys carry explicit version tags (e.g., `tr1-v1`).
2. **Rotation**: `rotate_kek()` marks the previous active KEK `RETIRED` and activates `kek-v{N+1}`. Existing records encrypted under `RETIRED` KEKs remain decryptable.
3. **Revocation**: `revoke_kek(ver)` and `revoke_signing_key(key_id)` immediately reject any unwrap, sign, or verify operation using the revoked key.
4. **Recovery**: `recover_kek(ver)` restores a `RETIRED` KEK if needed, but **never** silently un-revokes a `REVOKED` key.

## 4. Integration with Modules 1, 2 & 3

- **Module 1 (`SecurityGateway`)**: All KMS key generation, unwrap, rotation, revocation, and signature rejection events are logged via `gateway.logger.log_event(...)` without exposing plaintext questions or key material.
- **Module 2 (`AccessController`)**: `TrusteeCryptoService` and `PaperPackageCryptoService` delegate MFA, RBAC, duplicate-approval rejection, 3-of-5 quorum, time-`T` release, and centre-to-paper binding directly to Module 2's `AccessController`.
- **Module 3 (`EnvelopeCipher` / `SecureDataRepository`)**: `LocalDevKMSProvider` implements Module 3's `KMSProvider` ABC directly and is tested with Module 3's `EnvelopeCipher`. Metadata-only paper selection remains untouched and receives no plaintext questions or decryption keys.

## 5. Production Deployment & Key-Management Instructions

1. Deploy the KMS adapter service exclusively on `kms_net` (`internal: true`) as defined in [docker-compose.network.yml](file:///Users/punithm/desktop/HACK/infra/docker/docker-compose.network.yml).
2. Inject an external HSM/KMS client into `ProductionHSMKMSAdapter` via IAM/workload identity (no static keys in Git, source code, or database tables).
3. Install `cryptography` in the production backend image alongside OpenSSL 3+/4+.
4. Provision each of the 100 offline examination centres with its own centre-bound credential and `PAPER-ID` package; never distribute a shared decryption key across centres.
