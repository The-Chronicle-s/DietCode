"""Advanced KMSProvider implementation, local dev provider, and production HSM adapter."""

import base64
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from data_protection.kms import KMSProvider, WrappedDataKey
from network_security import SecurityGateway

from .primitives import (
    CryptoSecurityError,
    NonceGuard,
    aes_256_gcm_decrypt,
    aes_256_gcm_encrypt,
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
)


@dataclass
class KeyVersionMetadata:
    """Lifecycle metadata for a KEK or signing key version."""

    key_id: str
    version: str
    status: str  # "ACTIVE", "RETIRED", "REVOKED"
    purpose: str  # "KEK" or "SIGNING"


class AdvancedKMSProvider(KMSProvider):
    """Module 4 KMS implementation compatible with Module 3's KMSProvider contract.

    Uses AES-256-GCM for DEK wrapping and Ed25519 for digital signatures.
    """

    def __init__(self, gateway: Optional[SecurityGateway] = None) -> None:
        self._lock = threading.Lock()
        self._gateway = gateway
        self._nonce_guard = NonceGuard()
        self._kek_counter = 1
        self._active_kek_version = f"kek-v{self._kek_counter}"
        self._keks: Dict[str, bytes] = {self._active_kek_version: secrets.token_bytes(32)}
        self._kek_status: Dict[str, str] = {self._active_kek_version: "ACTIVE"}
        self._signing_keys: Dict[str, Dict[str, Any]] = {}
        self._revoked_signing_keys: set[str] = set()

    def _audit(self, event_type: str, action: str, reason: str, key_ref: str) -> None:
        if self._gateway is None:
            return
        self._gateway.logger.log_event(
            event_type=event_type,
            severity="INFO" if action == "ALLOW" else "HIGH",
            action=action,
            client_ip="internal-kms",
            method="KMS",
            path="/internal/kms",
            reason=reason,
            details={"key_ref": key_ref},
        )

    @property
    def active_key_version(self) -> str:
        return self._active_kek_version

    def list_kek_versions(self) -> List[KeyVersionMetadata]:
        with self._lock:
            return [
                KeyVersionMetadata(key_id="master-kek", version=ver, status=status, purpose="KEK")
                for ver, status in self._kek_status.items()
            ]

    def generate_data_key(self, context: str) -> WrappedDataKey:
        with self._lock:
            ver = self._active_kek_version
            if self._kek_status.get(ver) != "ACTIVE":
                raise CryptoSecurityError("Active KEK is not in ACTIVE state")
            kek = self._keks[ver]

        dek = secrets.token_bytes(32)
        aad = f"kek-wrap:{ver}:{context}".encode("utf-8")
        iv, ct, tag = aes_256_gcm_encrypt(kek, dek, aad, nonce_guard=self._nonce_guard, key_id=ver)
        blob = base64.b64encode(iv + tag + ct).decode("ascii")
        self._audit("kms_dek_generated", "ALLOW", f"Generated DEK under {ver}", ver)
        return WrappedDataKey(kek_version=ver, plaintext_dek=dek, wrapped_dek_b64=blob)

    def unwrap_data_key(self, kek_version: str, wrapped_dek_b64: str, context: str) -> bytes:
        with self._lock:
            status = self._kek_status.get(kek_version)
            kek = self._keks.get(kek_version)

        if kek is None:
            self._audit("kms_unwrap_denied", "BLOCK", "Unknown KEK version", kek_version)
            raise CryptoSecurityError(f"Unknown KEK version: {kek_version}")
        if status == "REVOKED":
            self._audit("kms_revoked_key_rejected", "BLOCK", "Revoked KEK rejected", kek_version)
            raise CryptoSecurityError(f"KEK version {kek_version} is revoked")

        raw = base64.b64decode(wrapped_dek_b64)
        if len(raw) < 28:
            raise CryptoSecurityError("Malformed wrapped DEK")
        iv, tag, ct = raw[:12], raw[12:28], raw[28:]
        aad = f"kek-wrap:{kek_version}:{context}".encode("utf-8")
        dek = aes_256_gcm_decrypt(kek, iv, ct, tag, aad)
        self._audit("kms_dek_unwrapped", "ALLOW", f"Unwrapped DEK under {kek_version}", kek_version)
        return dek

    def rotate_kek(self) -> str:
        with self._lock:
            old_ver = self._active_kek_version
            if self._kek_status.get(old_ver) == "ACTIVE":
                self._kek_status[old_ver] = "RETIRED"
            self._kek_counter += 1
            new_ver = f"kek-v{self._kek_counter}"
            self._keks[new_ver] = secrets.token_bytes(32)
            self._kek_status[new_ver] = "ACTIVE"
            self._active_kek_version = new_ver
        self._audit("kms_kek_rotated", "ALLOW", f"Rotated KEK {old_ver} -> {new_ver}", new_ver)
        return new_ver

    def revoke_kek(self, kek_version: str) -> None:
        with self._lock:
            if kek_version not in self._keks:
                raise CryptoSecurityError(f"Unknown KEK version: {kek_version}")
            self._kek_status[kek_version] = "REVOKED"
        self._audit("kms_kek_revoked", "ALLOW", f"Revoked KEK {kek_version}", kek_version)

    def recover_kek(self, kek_version: str) -> None:
        """Restore a RETIRED KEK to ACTIVE or RETIRED recovery state (never silently un-revokes)."""
        with self._lock:
            status = self._kek_status.get(kek_version)
            if status is None:
                raise CryptoSecurityError(f"Unknown KEK version: {kek_version}")
            if status == "REVOKED":
                raise CryptoSecurityError("Revoked KEK cannot be recovered without formal re-keying")
            self._kek_status[kek_version] = "ACTIVE"
            self._active_kek_version = kek_version
        self._audit("kms_kek_recovered", "ALLOW", f"Recovered KEK {kek_version}", kek_version)

    # --- Digital Signature Lifecycle ---

    def create_signing_key(self, key_id: str, owner_id: str, version: str = "sig-v1") -> bytes:
        priv_pem, pub_pem = generate_ed25519_keypair()
        with self._lock:
            self._signing_keys[key_id] = {
                "owner_id": owner_id,
                "version": version,
                "private_pem": priv_pem,
                "public_pem": pub_pem,
            }
            self._revoked_signing_keys.discard(key_id)
        self._audit("kms_signing_key_created", "ALLOW", f"Created Ed25519 key {key_id}", key_id)
        return pub_pem

    def get_signing_key_version(self, key_id: str) -> str:
        with self._lock:
            rec = self._signing_keys.get(key_id)
            if rec is None:
                raise CryptoSecurityError(f"Unknown signing key: {key_id}")
            return str(rec["version"])

    def revoke_signing_key(self, key_id: str) -> None:
        with self._lock:
            if key_id not in self._signing_keys:
                raise CryptoSecurityError(f"Unknown signing key: {key_id}")
            self._revoked_signing_keys.add(key_id)
        self._audit("kms_signing_key_revoked", "ALLOW", f"Revoked signing key {key_id}", key_id)

    def sign(self, key_id: str, actor_id: str, domain: str, message: bytes) -> bytes:
        with self._lock:
            if key_id in self._revoked_signing_keys:
                self._audit("kms_revoked_signing_key", "BLOCK", "Revoked signing key rejected", key_id)
                raise CryptoSecurityError(f"Signing key {key_id} is revoked")
            rec = self._signing_keys.get(key_id)
            if rec is None:
                raise CryptoSecurityError(f"Unknown signing key: {key_id}")
            if rec["owner_id"] != actor_id:
                self._audit("kms_unauthorized_sign", "BLOCK", "Actor does not own signing key", key_id)
                raise CryptoSecurityError("Unauthorised signing key access")
            priv_pem = rec["private_pem"]

        sig = ed25519_sign(priv_pem, domain, message)
        self._audit("kms_signed", "ALLOW", f"Signed message in domain {domain}", key_id)
        return sig

    def verify(self, key_id: str, domain: str, message: bytes, signature: bytes) -> bool:
        with self._lock:
            if key_id in self._revoked_signing_keys:
                self._audit("kms_revoked_verify_rejected", "BLOCK", "Verification rejected for revoked key", key_id)
                return False
            rec = self._signing_keys.get(key_id)
            if rec is None:
                return False
            pub_pem = rec["public_pem"]
        return ed25519_verify(pub_pem, domain, message, signature)


class LocalDevKMSProvider(AdvancedKMSProvider):
    """LOCAL DEVELOPMENT / TEST KMS PROVIDER ONLY.

    WARNING: Keys are held in local process memory for testing. Do NOT describe or
    deploy this class as a hardware security module (HSM) or production KMS.
    """


class ProductionHSMKMSAdapter(KMSProvider):
    """Production KMS / HSM integration contract (AWS KMS / GCP Cloud KMS / PKCS#11 HSM).

    Delegates all KEK wrapping/unwrapping and signing to an external HSM/KMS client.
    Raises NotImplementedError if no external HSM client is configured.
    """

    def __init__(self, external_client: Optional[Any] = None, key_arn_or_id: str = "") -> None:
        self._client = external_client
        self._key_id = key_arn_or_id

    @property
    def active_key_version(self) -> str:
        if self._client is None:
            raise NotImplementedError("ProductionHSMKMSAdapter requires a configured external HSM/KMS client")
        return str(self._client.active_key_version)

    def generate_data_key(self, context: str) -> WrappedDataKey:
        if self._client is None:
            raise NotImplementedError("External HSM/KMS client not configured for generate_data_key")
        return self._client.generate_data_key(key_id=self._key_id, encryption_context={"context": context})

    def unwrap_data_key(self, kek_version: str, wrapped_dek_b64: str, context: str) -> bytes:
        if self._client is None:
            raise NotImplementedError("External HSM/KMS client not configured for unwrap_data_key")
        return self._client.decrypt(
            key_id=kek_version, ciphertext_blob=base64.b64decode(wrapped_dek_b64), encryption_context={"context": context}
        )

    def rotate_kek(self) -> str:
        if self._client is None:
            raise NotImplementedError("External HSM/KMS client not configured for rotate_kek")
        return str(self._client.rotate_key(self._key_id))
