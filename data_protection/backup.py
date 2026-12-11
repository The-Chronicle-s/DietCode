"""Encrypted database backup, integrity verification, and disaster recovery."""

import hashlib
import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass

from auth_access import AccessController, Role, SessionRecord, TokenClaims
from network_security import SecurityGateway

from .encryption import EncryptedEnvelope, EnvelopeCipher


class BackupError(Exception):
    """Raised when backup/restore authorization or integrity verification fails."""


@dataclass(frozen=True)
class BackupReceipt:
    """Metadata returned for an encrypted backup operation."""

    backup_path: str
    backup_sha256: str
    kek_version: str


class BackupManager:
    """Creates, verifies, and restores envelope-encrypted database backups."""

    def __init__(
        self,
        cipher: EnvelopeCipher,
        access_controller: AccessController,
        gateway: SecurityGateway,
    ) -> None:
        self._cipher = cipher
        self._access = access_controller
        self._gateway = gateway

    def _audit(self, event_type: str, action: str, actor_id: str, reason: str) -> None:
        self._gateway.logger.log_event(
            event_type=event_type,
            severity="INFO" if action == "ALLOW" else "HIGH",
            action=action,
            client_ip="internal-backup",
            method="BACKUP",
            path="/internal/backup",
            reason=reason,
            details={"actor_id": actor_id},
        )

    def create_encrypted_backup(
        self,
        claims: TokenClaims,
        session: SessionRecord,
        source_conn: sqlite3.Connection,
        backup_path: str,
    ) -> BackupReceipt:
        self._access.authorize_admin_operation(claims, session)
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            tmp_path = tmp.name

        try:
            dst = sqlite3.connect(tmp_path)
            try:
                source_conn.backup(dst)
            finally:
                dst.close()

            with open(tmp_path, "rb") as fh:
                raw_db = fh.read()
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        env = self._cipher.encrypt(raw_db, aad_context="backup:ghostpaper-db")
        payload = {
            "kek_version": env.kek_version,
            "wrapped_dek_b64": env.wrapped_dek_b64,
            "iv_b64": env.iv_b64,
            "ciphertext_b64": env.ciphertext_b64,
            "auth_tag_b64": env.auth_tag_b64,
        }
        serialized = json.dumps(payload, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(serialized).hexdigest()
        envelope_doc = {"backup_sha256": digest, "envelope": payload}

        with open(backup_path, "w", encoding="utf-8") as fh:
            json.dump(envelope_doc, fh)

        self._audit("db_backup_created", "ALLOW", claims.user_id, f"Encrypted backup created ({digest[:12]})")
        return BackupReceipt(backup_path=backup_path, backup_sha256=digest, kek_version=env.kek_version)

    def verify_and_restore(
        self,
        claims: TokenClaims,
        session: SessionRecord,
        backup_path: str,
        target_db_path: str,
        expected_sha256: str,
    ) -> None:
        self._access.authorize_admin_operation(claims, session)
        with open(backup_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)

        payload = doc["envelope"]
        serialized = json.dumps(payload, sort_keys=True).encode("utf-8")
        actual_sha256 = hashlib.sha256(serialized).hexdigest()
        if actual_sha256 != expected_sha256 or doc.get("backup_sha256") != actual_sha256:
            self._audit("db_backup_tampered", "BLOCK", claims.user_id, "Backup SHA-256 verification failed")
            raise BackupError("Backup integrity verification failed")

        env = EncryptedEnvelope(
            kek_version=payload["kek_version"],
            wrapped_dek_b64=payload["wrapped_dek_b64"],
            iv_b64=payload["iv_b64"],
            ciphertext_b64=payload["ciphertext_b64"],
            auth_tag_b64=payload["auth_tag_b64"],
        )
        try:
            raw_db = self._cipher.decrypt(env, aad_context="backup:ghostpaper-db")
        except ValueError as exc:
            self._audit("db_backup_tampered", "BLOCK", claims.user_id, "Backup AEAD decryption failed")
            raise BackupError("Backup decryption failed") from exc

        with open(target_db_path, "wb") as fh:
            fh.write(raw_db)

        self._audit("db_backup_restored", "ALLOW", claims.user_id, "Encrypted backup verified and restored")

    def delete_backup(
        self,
        claims: TokenClaims,
        session: SessionRecord,
        backup_path: str,
    ) -> None:
        _ = backup_path
        if claims.role != Role.ADMIN or not (claims.mfa_verified and session.mfa_verified):
            self._audit("db_backup_delete_denied", "BLOCK", claims.user_id, "Unauthorised backup deletion blocked")
            raise BackupError("Unauthorised deletion of backups is prohibited")
        self._audit("db_backup_delete_denied", "BLOCK", claims.user_id, "Immutable backup retention policy blocks deletion")
        raise BackupError("Backups are protected by immutable retention policy")
