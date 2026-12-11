"""Persistent append-only SHA-256 hash-chained and Ed25519-signed audit store."""

import base64
import hashlib
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from crypto_security import AdvancedKMSProvider

from .models import (
    AuditVerificationReport,
    IncidentSeverity,
    NormalizedSecurityEvent,
    SignedCheckpoint,
)


_REDACT_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(password|secret|token|api_key|encryption_key)\s*[=:]\s*\S+", re.IGNORECASE),
)

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "token",
        "authorization",
        "secret",
        "key",
        "encryption_key",
        "private_key",
        "question_text",
        "questions",
        "paper_content",
        "answer",
        "options",
    }
)


def sanitize_metadata(value: Any) -> Any:
    """Redact credentials, keys, and examination question plaintext."""
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in _SENSITIVE_KEYS else sanitize_metadata(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_metadata(v) for v in value]
    if isinstance(value, str):
        out = value[:512]
        for pat in _REDACT_PATTERNS:
            out = pat.sub(r"\1[REDACTED]", out)
        return out
    return value


class TamperEvidentAuditStore:
    """SQLite-persisted append-only audit store with SHA-256 chaining and Ed25519 checkpoints."""

    DOMAIN_AUDIT = "ghostpaper.central.audit.v1"
    DOMAIN_CHECKPOINT = "ghostpaper.central.checkpoint.v1"

    def __init__(
        self,
        db_path: str,
        kms: AdvancedKMSProvider,
        signing_key_id: str,
        signer_actor_id: str,
    ) -> None:
        self._db_path = db_path
        self._kms = kms
        self._signing_key_id = signing_key_id
        self._signer_actor_id = signer_actor_id
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS gp_central_audit (
                    seq                 INTEGER PRIMARY KEY,
                    event_id            TEXT NOT NULL UNIQUE,
                    ingested_at_iso     TEXT NOT NULL,
                    source_timestamp    TEXT NOT NULL,
                    timestamp_source    TEXT NOT NULL,
                    source_module       TEXT NOT NULL,
                    category            TEXT NOT NULL,
                    severity            TEXT NOT NULL,
                    actor_id            TEXT NOT NULL,
                    role                TEXT NOT NULL,
                    centre_id           TEXT NOT NULL,
                    device_id           TEXT NOT NULL,
                    paper_id            TEXT NOT NULL,
                    action              TEXT NOT NULL,
                    result              TEXT NOT NULL,
                    correlation_id      TEXT NOT NULL,
                    metadata_json       TEXT NOT NULL,
                    prev_hash           TEXT NOT NULL,
                    record_hash         TEXT NOT NULL,
                    signature_b64       TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gp_audit_checkpoints (
                    checkpoint_id       TEXT PRIMARY KEY,
                    created_at_iso      TEXT NOT NULL,
                    last_seq            INTEGER NOT NULL,
                    last_record_hash    TEXT NOT NULL,
                    event_count         INTEGER NOT NULL,
                    signature_b64       TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _compute_record_hash(
        seq: int,
        event_id: str,
        ingested_at_iso: str,
        source_timestamp_iso: str,
        timestamp_source: str,
        source_module: str,
        category: str,
        severity: str,
        actor_id: str,
        role: str,
        centre_id: str,
        device_id: str,
        paper_id: str,
        action: str,
        result: str,
        correlation_id: str,
        metadata_json: str,
        prev_hash: str,
    ) -> str:
        canonical = "|".join(
            [
                str(seq),
                event_id,
                ingested_at_iso,
                source_timestamp_iso,
                timestamp_source,
                source_module,
                category,
                severity,
                actor_id,
                role,
                centre_id,
                device_id,
                paper_id,
                action,
                result,
                correlation_id,
                metadata_json,
                prev_hash,
            ]
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> NormalizedSecurityEvent:
        return NormalizedSecurityEvent(
            event_id=row["event_id"],
            seq=row["seq"],
            ingested_at_iso=row["ingested_at_iso"],
            source_timestamp_iso=row["source_timestamp"],
            timestamp_source=row["timestamp_source"],
            source_module=row["source_module"],
            category=row["category"],
            severity=IncidentSeverity(row["severity"]),
            actor_id=row["actor_id"],
            role=row["role"],
            centre_id=row["centre_id"],
            device_id=row["device_id"],
            paper_id=row["paper_id"],
            action=row["action"],
            result=row["result"],
            correlation_id=row["correlation_id"],
            metadata=json.loads(row["metadata_json"]),
            prev_hash=row["prev_hash"],
            record_hash=row["record_hash"],
            signature_b64=row["signature_b64"],
        )

    def ingest_event(
        self,
        event_id: str,
        source_timestamp_iso: str,
        timestamp_source: str,
        source_module: str,
        category: str,
        severity: IncidentSeverity,
        actor_id: str,
        role: str,
        centre_id: str,
        device_id: str,
        paper_id: str,
        action: str,
        result: str,
        correlation_id: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> tuple[NormalizedSecurityEvent, bool]:
        """Idempotently append an event to the persistent hash-chained log. Returns (event, is_new)."""
        sanitized = sanitize_metadata(metadata or {})
        metadata_json = json.dumps(sanitized, sort_keys=True)
        ingested_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM gp_central_audit WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing is not None:
                return self._row_to_event(existing), False

            last_row = self._conn.execute(
                "SELECT seq, record_hash FROM gp_central_audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = (last_row["seq"] + 1) if last_row else 1
            prev_hash = last_row["record_hash"] if last_row else ("0" * 64)

            rec_hash = self._compute_record_hash(
                seq=seq,
                event_id=event_id,
                ingested_at_iso=ingested_at,
                source_timestamp_iso=source_timestamp_iso,
                timestamp_source=timestamp_source,
                source_module=source_module,
                category=category,
                severity=severity.value,
                actor_id=actor_id,
                role=role,
                centre_id=centre_id,
                device_id=device_id,
                paper_id=paper_id,
                action=action,
                result=result,
                correlation_id=correlation_id,
                metadata_json=metadata_json,
                prev_hash=prev_hash,
            )
            sig = self._kms.sign(
                key_id=self._signing_key_id,
                actor_id=self._signer_actor_id,
                domain=self.DOMAIN_AUDIT,
                message=rec_hash.encode("ascii"),
            )
            sig_b64 = base64.b64encode(sig).decode("ascii")

            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO gp_central_audit (
                        seq, event_id, ingested_at_iso, source_timestamp, timestamp_source,
                        source_module, category, severity, actor_id, role, centre_id,
                        device_id, paper_id, action, result, correlation_id, metadata_json,
                        prev_hash, record_hash, signature_b64
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        seq,
                        event_id,
                        ingested_at,
                        source_timestamp_iso,
                        timestamp_source,
                        source_module,
                        category,
                        severity.value,
                        actor_id,
                        role,
                        centre_id,
                        device_id,
                        paper_id,
                        action,
                        result,
                        correlation_id,
                        metadata_json,
                        prev_hash,
                        rec_hash,
                        sig_b64,
                    ),
                )
            row = self._conn.execute(
                "SELECT * FROM gp_central_audit WHERE seq = ?", (seq,)
            ).fetchone()
            return self._row_to_event(row), True

    def create_checkpoint(self) -> SignedCheckpoint:
        with self._lock:
            last_row = self._conn.execute(
                "SELECT seq, record_hash FROM gp_central_audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            count_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM gp_central_audit").fetchone()
            last_seq = last_row["seq"] if last_row else 0
            last_hash = last_row["record_hash"] if last_row else ("0" * 64)
            event_count = int(count_row["cnt"])
            cp_id = f"CHK-{last_seq}-{event_count}"
            created_at = datetime.now(timezone.utc).isoformat()
            msg = f"{cp_id}|{created_at}|{last_seq}|{last_hash}|{event_count}".encode("utf-8")
            sig = self._kms.sign(
                key_id=self._signing_key_id,
                actor_id=self._signer_actor_id,
                domain=self.DOMAIN_CHECKPOINT,
                message=msg,
            )
            sig_b64 = base64.b64encode(sig).decode("ascii")
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO gp_audit_checkpoints
                        (checkpoint_id, created_at_iso, last_seq, last_record_hash, event_count, signature_b64)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (cp_id, created_at, last_seq, last_hash, event_count, sig_b64),
                )
        return SignedCheckpoint(cp_id, created_at, last_seq, last_hash, event_count, sig_b64)

    def verify_integrity(self) -> AuditVerificationReport:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM gp_central_audit ORDER BY seq ASC").fetchall()
            cps = self._conn.execute("SELECT * FROM gp_audit_checkpoints ORDER BY last_seq ASC").fetchall()

        expected_seq = 1
        expected_prev = "0" * 64
        seq_to_hash: Dict[int, str] = {}

        for row in rows:
            if row["seq"] != expected_seq:
                return AuditVerificationReport(
                    False, False, len(rows), len(cps), row["seq"], "Missing or reordered sequence number"
                )
            if row["prev_hash"] != expected_prev:
                return AuditVerificationReport(
                    False, False, len(rows), len(cps), row["seq"], "Previous hash mismatch"
                )
            computed = self._compute_record_hash(
                seq=row["seq"],
                event_id=row["event_id"],
                ingested_at_iso=row["ingested_at_iso"],
                source_timestamp_iso=row["source_timestamp"],
                timestamp_source=row["timestamp_source"],
                source_module=row["source_module"],
                category=row["category"],
                severity=row["severity"],
                actor_id=row["actor_id"],
                role=row["role"],
                centre_id=row["centre_id"],
                device_id=row["device_id"],
                paper_id=row["paper_id"],
                action=row["action"],
                result=row["result"],
                correlation_id=row["correlation_id"],
                metadata_json=row["metadata_json"],
                prev_hash=row["prev_hash"],
            )
            if row["record_hash"] != computed:
                return AuditVerificationReport(
                    False, False, len(rows), len(cps), row["seq"], "Modified audit record hash mismatch"
                )
            sig = base64.b64decode(row["signature_b64"])
            if not self._kms.verify(self._signing_key_id, self.DOMAIN_AUDIT, computed.encode("ascii"), sig):
                return AuditVerificationReport(
                    False, False, len(rows), len(cps), row["seq"], "Invalid Ed25519 record signature"
                )
            seq_to_hash[row["seq"]] = computed
            expected_prev = computed
            expected_seq += 1

        # Verify signed checkpoints against current chain (catches truncation / whole-chain deletion)
        for cp in cps:
            msg = (
                f"{cp['checkpoint_id']}|{cp['created_at_iso']}|{cp['last_seq']}|"
                f"{cp['last_record_hash']}|{cp['event_count']}"
            ).encode("utf-8")
            sig = base64.b64decode(cp["signature_b64"])
            if not self._kms.verify(self._signing_key_id, self.DOMAIN_CHECKPOINT, msg, sig):
                return AuditVerificationReport(
                    True, False, len(rows), len(cps), cp["last_seq"], "Invalid checkpoint signature"
                )
            if cp["last_seq"] > len(rows) or (
                cp["last_seq"] > 0 and seq_to_hash.get(cp["last_seq"]) != cp["last_record_hash"]
            ):
                return AuditVerificationReport(
                    False, False, len(rows), len(cps), cp["last_seq"], "Audit chain truncated or deleted relative to checkpoint"
                )

        return AuditVerificationReport(True, True, len(rows), len(cps), None, "OK")

    def query_events(
        self,
        source_module: Optional[str] = None,
        severity: Optional[IncidentSeverity] = None,
        centre_id: Optional[str] = None,
        start_iso: Optional[str] = None,
        end_iso: Optional[str] = None,
    ) -> List[NormalizedSecurityEvent]:
        clauses: List[str] = []
        params: List[Any] = []
        if source_module:
            clauses.append("source_module = ?")
            params.append(source_module)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.value)
        if centre_id:
            clauses.append("centre_id = ?")
            params.append(centre_id)
        if start_iso:
            clauses.append("source_timestamp >= ?")
            params.append(start_iso)
        if end_iso:
            clauses.append("source_timestamp <= ?")
            params.append(end_iso)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM gp_central_audit {where_sql} ORDER BY seq ASC",
                params,
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
