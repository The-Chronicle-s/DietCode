"""Secure database repository with parameterized SQL, envelope encryption, and RBAC/RLS enforcement."""

import hashlib
import json
import sqlite3
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

from auth_access import AccessController, AuthorizationError, Role, SessionRecord, TokenClaims
from network_security import SecurityGateway

from .encryption import EncryptedEnvelope, EnvelopeCipher


class DatabaseAccessError(Exception):
    """Raised when a DB role, integrity check, fingerprint, or export policy is violated."""


class SecureDataRepository:
    """Parameterized SQLite/PostgreSQL-compatible repository with envelope encryption."""

    def __init__(
        self,
        db_path: str,
        cipher: EnvelopeCipher,
        access_controller: AccessController,
        gateway: SecurityGateway,
    ) -> None:
        self._db_path = db_path
        self._cipher = cipher
        self._access = access_controller
        self._gateway = gateway
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS gp_questions (
                    question_id     TEXT PRIMARY KEY,
                    topic           TEXT NOT NULL,
                    setter_id       TEXT NOT NULL,
                    kek_version     TEXT NOT NULL,
                    wrapped_dek     TEXT NOT NULL,
                    iv_b64          TEXT NOT NULL,
                    ciphertext_b64  TEXT NOT NULL,
                    auth_tag_b64    TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gp_paper_packages (
                    paper_id        TEXT NOT NULL,
                    centre_id       TEXT NOT NULL,
                    version         TEXT NOT NULL,
                    fingerprint     TEXT NOT NULL,
                    package_sha256  TEXT NOT NULL,
                    kek_version     TEXT NOT NULL,
                    wrapped_dek     TEXT NOT NULL,
                    iv_b64          TEXT NOT NULL,
                    ciphertext_b64  TEXT NOT NULL,
                    auth_tag_b64    TEXT NOT NULL,
                    question_ids    TEXT NOT NULL,
                    PRIMARY KEY (paper_id, centre_id, version)
                );
                """
            )

    def _audit_db(self, event_type: str, action: str, actor_id: str, reason: str) -> None:
        self._gateway.logger.log_event(
            event_type=event_type,
            severity="INFO" if action == "ALLOW" else "HIGH",
            action=action,
            client_ip="internal-db",
            method="SQL",
            path="/internal/db",
            reason=reason,
            details={"actor_id": actor_id},
        )

    def _require_valid_session(self, claims: TokenClaims, session: Optional[SessionRecord]) -> None:
        if session is None or session.revoked or session.user_id != claims.user_id:
            self._audit_db("db_unauthorised_access", "BLOCK", claims.user_id, "Invalid or revoked session")
            raise DatabaseAccessError("Unauthorised database access: invalid session")

    def store_question(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        question_id: str,
        topic: str,
        plaintext_question: str,
    ) -> None:
        self._require_valid_session(claims, session)
        if claims.role != Role.SETTER:
            self._audit_db("db_role_write_denied", "BLOCK", claims.user_id, f"Role {claims.role.value} cannot write questions")
            raise DatabaseAccessError("Only setters may store questions")

        self._access.authorize_setter_question(claims, session, claims.user_id, write=True)
        aad = f"question:{question_id}:{claims.user_id}"
        env = self._cipher.encrypt(plaintext_question.encode("utf-8"), aad_context=aad)

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO gp_questions
                    (question_id, topic, setter_id, kek_version, wrapped_dek, iv_b64, ciphertext_b64, auth_tag_b64)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(question_id) DO UPDATE SET
                    topic = excluded.topic,
                    kek_version = excluded.kek_version,
                    wrapped_dek = excluded.wrapped_dek,
                    iv_b64 = excluded.iv_b64,
                    ciphertext_b64 = excluded.ciphertext_b64,
                    auth_tag_b64 = excluded.auth_tag_b64
                WHERE gp_questions.setter_id = excluded.setter_id
                """,
                (
                    question_id,
                    topic,
                    claims.user_id,
                    env.kek_version,
                    env.wrapped_dek_b64,
                    env.iv_b64,
                    env.ciphertext_b64,
                    env.auth_tag_b64,
                ),
            )
        self._audit_db("db_question_stored", "ALLOW", claims.user_id, f"Encrypted question {question_id} stored")

    def get_question(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        question_id: str,
    ) -> str:
        self._require_valid_session(claims, session)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM gp_questions WHERE question_id = ?",
                (question_id,),
            ).fetchone()
        if row is None:
            raise DatabaseAccessError("Question not found")

        self._access.authorize_setter_question(claims, session, row["setter_id"], write=False)
        env = EncryptedEnvelope(
            kek_version=row["kek_version"],
            wrapped_dek_b64=row["wrapped_dek"],
            iv_b64=row["iv_b64"],
            ciphertext_b64=row["ciphertext_b64"],
            auth_tag_b64=row["auth_tag_b64"],
        )
        aad = f"question:{question_id}:{row['setter_id']}"
        return self._cipher.decrypt(env, aad_context=aad).decode("utf-8")

    def list_question_metadata(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        topic: Optional[str] = None,
    ) -> List[Dict[str, str]]:
        """Metadata-only selection query; never reads or decrypts ciphertext."""
        self._require_valid_session(claims, session)
        if claims.role not in (Role.ADMIN, Role.SETTER):
            raise DatabaseAccessError("Role not permitted to list question metadata")

        with self._lock:
            if topic is not None:
                rows = self._conn.execute(
                    "SELECT question_id, topic, setter_id FROM gp_questions WHERE topic = ?",
                    (topic,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT question_id, topic, setter_id FROM gp_questions"
                ).fetchall()
        return [{"question_id": r["question_id"], "topic": r["topic"], "setter_id": r["setter_id"]} for r in rows]

    def delete_question(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        question_id: str,
    ) -> None:
        self._require_valid_session(claims, session)
        # Least-privilege: auditors, centres, trustees, and setters cannot hard-delete questions
        self._audit_db("db_delete_denied", "BLOCK", claims.user_id, f"Role {claims.role.value} denied DELETE on gp_questions")
        raise DatabaseAccessError("Direct deletion of encrypted question records is prohibited")

    def store_paper_package(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        paper_id: str,
        centre_id: str,
        version: str,
        question_ids: List[str],
        plaintext_paper: bytes,
        fingerprint: str,
    ) -> str:
        self._require_valid_session(claims, session)
        if claims.role != Role.ADMIN:
            self._audit_db("db_paper_write_denied", "BLOCK", claims.user_id, f"Role {claims.role.value} cannot store paper packages")
            raise DatabaseAccessError("Only authorised admin generation pipeline may store paper packages")
        self._access.authorize_admin_operation(claims, session)

        aad = f"paper:{paper_id}:{centre_id}:{version}"
        env = self._cipher.encrypt(plaintext_paper, aad_context=aad)
        digest = hashlib.sha256(
            f"{paper_id}|{centre_id}|{version}|{fingerprint}|{env.ciphertext_b64}|{env.auth_tag_b64}".encode("utf-8")
        ).hexdigest()

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO gp_paper_packages
                    (paper_id, centre_id, version, fingerprint, package_sha256, kek_version,
                     wrapped_dek, iv_b64, ciphertext_b64, auth_tag_b64, question_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    paper_id,
                    centre_id,
                    version,
                    fingerprint,
                    digest,
                    env.kek_version,
                    env.wrapped_dek_b64,
                    env.iv_b64,
                    env.ciphertext_b64,
                    env.auth_tag_b64,
                    json.dumps(question_ids),
                ),
            )
        self._audit_db("db_paper_stored", "ALLOW", claims.user_id, f"Stored encrypted package {paper_id}/{version} for {centre_id}")
        return digest

    def fetch_centre_paper(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        requested_centre_id: str,
        requested_paper_id: str,
        version: str,
        expected_fingerprint: str,
        nonce: str,
        counter: int,
        now: Optional[datetime] = None,
    ) -> bytes:
        self._require_valid_session(claims, session)
        self._access.authorize_centre_paper_access(
            claims=claims,
            session=session,
            requested_centre_id=requested_centre_id,
            requested_paper_id=requested_paper_id,
            nonce=nonce,
            counter=counter,
            now=now,
        )

        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM gp_paper_packages
                WHERE paper_id = ? AND centre_id = ? AND version = ?
                """,
                (requested_paper_id, requested_centre_id, version),
            ).fetchone()

        if row is None:
            raise DatabaseAccessError("Assigned paper package not found")

        if row["fingerprint"] != expected_fingerprint:
            self._audit_db("db_invalid_fingerprint", "BLOCK", claims.user_id, "Paper fingerprint mismatch")
            raise DatabaseAccessError("Invalid paper fingerprint detected")

        expected_digest = hashlib.sha256(
            f"{row['paper_id']}|{row['centre_id']}|{row['version']}|{row['fingerprint']}|{row['ciphertext_b64']}|{row['auth_tag_b64']}".encode("utf-8")
        ).hexdigest()
        if row["package_sha256"] != expected_digest:
            self._audit_db("db_package_tampered", "BLOCK", claims.user_id, "Paper package integrity digest mismatch")
            raise DatabaseAccessError("Tampered encrypted paper package rejected")

        env = EncryptedEnvelope(
            kek_version=row["kek_version"],
            wrapped_dek_b64=row["wrapped_dek"],
            iv_b64=row["iv_b64"],
            ciphertext_b64=row["ciphertext_b64"],
            auth_tag_b64=row["auth_tag_b64"],
        )
        aad = f"paper:{requested_paper_id}:{requested_centre_id}:{version}"
        try:
            return self._cipher.decrypt(env, aad_context=aad)
        except ValueError as exc:
            self._audit_db("db_package_tampered", "BLOCK", claims.user_id, "AEAD decryption failed")
            raise DatabaseAccessError("Tampered encrypted paper package rejected") from exc

    def attempt_bulk_export(self, claims: TokenClaims, session: Optional[SessionRecord]) -> None:
        self._require_valid_session(claims, session)
        self._audit_db("db_bulk_export_blocked", "BLOCK", claims.user_id, f"Bulk export denied for role {claims.role.value}")
        raise DatabaseAccessError("Unauthorised bulk database export is prohibited")

    def raw_connection_for_backup(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        with self._lock:
            self._conn.close()
