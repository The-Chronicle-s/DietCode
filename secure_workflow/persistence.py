"""Persistent SQLite storage & migrations for Ghost Paper end-to-end workflow."""

import base64
import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


MIGRATIONS: List[Tuple[int, str, List[str]]] = [
    (
        1,
        "Initial persistent workflow schema (vault, papers, dispatch, centre, student, kms)",
        [
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS kms_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS vault_metadata (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                fingerprint TEXT NOT NULL,
                total_questions INTEGER NOT NULL,
                accepted_count INTEGER NOT NULL,
                rejected_count INTEGER NOT NULL,
                topic_distribution_json TEXT NOT NULL,
                setter_count INTEGER NOT NULL,
                encryption_status TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                upload_timestamp TEXT NOT NULL,
                source_filename TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS blind_question_index (
                question_id TEXT PRIMARY KEY,
                topic TEXT NOT NULL,
                setter_id TEXT NOT NULL,
                difficulty INTEGER NOT NULL,
                marks INTEGER NOT NULL,
                approved INTEGER NOT NULL DEFAULT 1
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS encrypted_question_vault (
                question_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                kek_version TEXT NOT NULL,
                wrapped_dek_b64 TEXT NOT NULL,
                iv_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                auth_tag_b64 TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS seed_ceremony_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                session_id TEXT NOT NULL,
                session_nonce TEXT NOT NULL,
                commitments_json TEXT NOT NULL,
                reveals_json TEXT NOT NULL,
                locked INTEGER NOT NULL,
                derived_seed_hex TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS paper_batches (
                variant TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                centre_count INTEGER NOT NULL,
                merkle_root TEXT NOT NULL,
                merkle_signature_b64 TEXT NOT NULL,
                locked INTEGER NOT NULL,
                report_json TEXT NOT NULL,
                hmac_key_b64 TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS generated_papers (
                paper_id TEXT PRIMARY KEY,
                variant TEXT NOT NULL,
                centre_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                question_ids_json TEXT NOT NULL,
                total_marks INTEGER NOT NULL,
                average_difficulty REAL NOT NULL,
                topic_counts_json TEXT NOT NULL,
                setter_counts_json TEXT NOT NULL,
                difficulty_counts_json TEXT NOT NULL,
                option_perm_commitments_json TEXT NOT NULL,
                perms_json TEXT NOT NULL,
                paper_fingerprint TEXT NOT NULL,
                merkle_proof_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(variant, centre_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS trustee_approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scope_key TEXT NOT NULL,
                trustee_id TEXT NOT NULL,
                paper_id TEXT NOT NULL,
                centre_id TEXT NOT NULL,
                merkle_root TEXT NOT NULL,
                key_id TEXT NOT NULL,
                signature_b64 TEXT NOT NULL,
                nonce TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(scope_key, trustee_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS centre_dispatch_records (
                centre_id TEXT PRIMARY KEY,
                centre_name TEXT NOT NULL,
                mode TEXT NOT NULL,
                paper_a_id TEXT NOT NULL,
                paper_b_id TEXT NOT NULL,
                paper_a_fingerprint TEXT NOT NULL,
                paper_b_fingerprint TEXT NOT NULL,
                encryption_status TEXT NOT NULL,
                trustee_approval_status TEXT NOT NULL,
                dispatch_status TEXT NOT NULL,
                ack_status TEXT NOT NULL,
                ack_timestamp TEXT NOT NULL,
                last_verified_timestamp TEXT NOT NULL,
                merkle_verified INTEGER NOT NULL DEFAULT 0,
                encryption_verified INTEGER NOT NULL DEFAULT 0,
                release_authorized INTEGER NOT NULL DEFAULT 0,
                release_time_iso TEXT NOT NULL,
                bundle_a_json TEXT NOT NULL,
                bundle_b_json TEXT NOT NULL,
                delivery_attempts INTEGER NOT NULL DEFAULT 0,
                idempotency_key TEXT NOT NULL,
                last_error TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS used_offline_tokens (
                token_hash TEXT PRIMARY KEY,
                centre_id TEXT NOT NULL,
                used_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS student_sessions (
                exam_session_id TEXT PRIMARY KEY,
                centre_id TEXT NOT NULL,
                seat_id TEXT NOT NULL,
                student_id TEXT NOT NULL,
                variant TEXT NOT NULL,
                paper_id TEXT NOT NULL,
                total_questions INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                expires_at_epoch INTEGER NOT NULL,
                terminated INTEGER NOT NULL DEFAULT 0,
                answers_json TEXT NOT NULL,
                delivered_indices_json TEXT NOT NULL,
                violations_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS workflow_config (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
        ],
    ),
    (
        2,
        "Add extra_metadata_json column to blind_question_index for full CSV schema preservation",
        [
            "ALTER TABLE blind_question_index ADD COLUMN extra_metadata_json TEXT NOT NULL DEFAULT '{}'",
        ],
    ),
    (
        3,
        "Add command_live_events table for persistent real-time Command Center SSE replay",
        [
            """
            CREATE TABLE IF NOT EXISTS command_live_events (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                module TEXT NOT NULL,
                summary TEXT NOT NULL,
                centre_id TEXT NOT NULL DEFAULT '',
                paper_variant TEXT NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_command_live_events_seq ON command_live_events(seq_id)",
        ],
    ),
    (
        4,
        "Add paper_tracker_alerts and paper_tracker_agents tables for PAPER TRACKER monitoring",
        [
            """
            CREATE TABLE IF NOT EXISTS paper_tracker_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL UNIQUE,
                centre_id TEXT NOT NULL,
                exam_id TEXT NOT NULL DEFAULT '',
                paper_variant TEXT NOT NULL DEFAULT 'NONE',
                paper_id TEXT NOT NULL DEFAULT '',
                event_type TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                device_id TEXT NOT NULL DEFAULT '',
                occurred_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                evidence_json TEXT NOT NULL DEFAULT '{}',
                signature_b64 TEXT NOT NULL DEFAULT '',
                investigation_status TEXT NOT NULL DEFAULT 'OPEN',
                investigation_notes TEXT NOT NULL DEFAULT '',
                investigated_by TEXT NOT NULL DEFAULT ''
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_pt_alerts_centre ON paper_tracker_alerts(centre_id)",
            "CREATE INDEX IF NOT EXISTS idx_pt_alerts_sev ON paper_tracker_alerts(severity)",
            "CREATE INDEX IF NOT EXISTS idx_pt_alerts_time ON paper_tracker_alerts(received_at)",
            """
            CREATE TABLE IF NOT EXISTS paper_tracker_agents (
                centre_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                public_key_pem TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                suspended_reason TEXT NOT NULL DEFAULT '',
                last_heartbeat_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
        ],
    ),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class WorkflowDatabase:
    """Transactional SQLite persistence for the Ghost Paper end-to-end workflow."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
        self._apply_migrations()

    def _apply_migrations(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    description TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            applied = {
                row["version"]
                for row in self._conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for version, desc, statements in MIGRATIONS:
                if version in applied:
                    continue
                for stmt in statements:
                    self._conn.execute(stmt)
                self._conn.execute(
                    "INSERT INTO schema_migrations (version, description, applied_at) VALUES (?, ?, ?)",
                    (version, desc, _now_iso()),
                )

    def get_applied_migrations(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT version, description, applied_at FROM schema_migrations ORDER BY version ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    # --- KMS persistence ---
    def save_kms_state(self, kms: Any) -> None:
        with kms._lock:
            payload = {
                "kek_counter": kms._kek_counter,
                "active_kek_version": kms._active_kek_version,
                "keks": {k: base64.b64encode(v).decode("ascii") for k, v in kms._keks.items()},
                "kek_status": dict(kms._kek_status),
                "revoked_signing_keys": sorted(kms._revoked_signing_keys),
                "signing_keys": {
                    kid: {
                        "owner_id": info["owner_id"],
                        "version": info["version"],
                        "private_pem_b64": base64.b64encode(info["private_pem"]).decode("ascii"),
                        "public_pem_b64": base64.b64encode(info["public_pem"]).decode("ascii"),
                    }
                    for kid, info in kms._signing_keys.items()
                },
            }
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO kms_state (id, state_json, updated_at) VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET state_json=excluded.state_json, updated_at=excluded.updated_at
                """,
                (json.dumps(payload), _now_iso()),
            )

    def load_kms_state(self, kms: Any) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT state_json FROM kms_state WHERE id=1").fetchone()
        if row is None:
            return False
        payload = json.loads(row["state_json"])
        with kms._lock:
            kms._kek_counter = int(payload["kek_counter"])
            kms._active_kek_version = str(payload["active_kek_version"])
            kms._keks = {k: base64.b64decode(v) for k, v in payload["keks"].items()}
            kms._kek_status = dict(payload["kek_status"])
            kms._revoked_signing_keys = set(payload.get("revoked_signing_keys", []))
            kms._signing_keys = {
                kid: {
                    "owner_id": info["owner_id"],
                    "version": info["version"],
                    "private_pem": base64.b64decode(info["private_pem_b64"]),
                    "public_pem": base64.b64decode(info["public_pem_b64"]),
                }
                for kid, info in payload["signing_keys"].items()
            }
        return True

    # --- Vault persistence ---
    def save_vault(
        self,
        metadata: Dict[str, Any],
        blind_entries: List[Dict[str, Any]],
        encrypted_records: List[Dict[str, Any]],
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM blind_question_index")
            self._conn.execute("DELETE FROM encrypted_question_vault")
            self._conn.executemany(
                """
                INSERT INTO blind_question_index (question_id, topic, setter_id, difficulty, marks, approved, extra_metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        e["question_id"],
                        e["topic"],
                        e["setter_id"],
                        int(e["difficulty"]),
                        int(e["marks"]),
                        1 if e.get("approved", True) else 0,
                        json.dumps(e.get("extra_metadata", {}), separators=(",", ":")),
                    )
                    for e in blind_entries
                ],
            )
            self._conn.executemany(
                """
                INSERT INTO encrypted_question_vault (
                    question_id, version, kek_version, wrapped_dek_b64, iv_b64, ciphertext_b64, auth_tag_b64
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r["question_id"],
                        r["version"],
                        r["kek_version"],
                        r["wrapped_dek_b64"],
                        r["iv_b64"],
                        r["ciphertext_b64"],
                        r["auth_tag_b64"],
                    )
                    for r in encrypted_records
                ],
            )
            self._conn.execute(
                """
                INSERT INTO vault_metadata (
                    id, fingerprint, total_questions, accepted_count, rejected_count,
                    topic_distribution_json, setter_count, encryption_status,
                    verification_status, upload_timestamp, source_filename
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    fingerprint=excluded.fingerprint,
                    total_questions=excluded.total_questions,
                    accepted_count=excluded.accepted_count,
                    rejected_count=excluded.rejected_count,
                    topic_distribution_json=excluded.topic_distribution_json,
                    setter_count=excluded.setter_count,
                    encryption_status=excluded.encryption_status,
                    verification_status=excluded.verification_status,
                    upload_timestamp=excluded.upload_timestamp,
                    source_filename=excluded.source_filename
                """,
                (
                    metadata["fingerprint"],
                    int(metadata["total_questions"]),
                    int(metadata["accepted_count"]),
                    int(metadata["rejected_count"]),
                    json.dumps(metadata["topic_distribution"]),
                    int(metadata["setter_count"]),
                    metadata["encryption_status"],
                    metadata["verification_status"],
                    metadata["upload_timestamp"],
                    metadata["source_filename"],
                ),
            )

    def load_vault(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            meta = self._conn.execute("SELECT * FROM vault_metadata WHERE id=1").fetchone()
            if meta is None:
                return None
            blind = self._conn.execute("SELECT * FROM blind_question_index").fetchall()
            enc = self._conn.execute("SELECT * FROM encrypted_question_vault").fetchall()
            return {
                "metadata": {
                    "fingerprint": meta["fingerprint"],
                    "total_questions": meta["total_questions"],
                    "accepted_count": meta["accepted_count"],
                    "rejected_count": meta["rejected_count"],
                    "topic_distribution": json.loads(meta["topic_distribution_json"]),
                    "setter_count": meta["setter_count"],
                    "encryption_status": meta["encryption_status"],
                    "verification_status": meta["verification_status"],
                    "upload_timestamp": meta["upload_timestamp"],
                    "source_filename": meta["source_filename"],
                },
                "blind_index": [dict(r) for r in blind],
                "encrypted_vault": [dict(r) for r in enc],
            }

    # --- Seed ceremony persistence ---
    def save_ceremony(self, state: Dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO seed_ceremony_state (
                    id, session_id, session_nonce, commitments_json, reveals_json,
                    locked, derived_seed_hex, updated_at
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    session_id=excluded.session_id,
                    session_nonce=excluded.session_nonce,
                    commitments_json=excluded.commitments_json,
                    reveals_json=excluded.reveals_json,
                    locked=excluded.locked,
                    derived_seed_hex=excluded.derived_seed_hex,
                    updated_at=excluded.updated_at
                """,
                (
                    state["session_id"],
                    state["session_nonce"],
                    json.dumps(state["commitments"]),
                    json.dumps(state["reveals"]),
                    1 if state["locked"] else 0,
                    state["derived_seed_hex"],
                    _now_iso(),
                ),
            )

    def load_ceremony(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM seed_ceremony_state WHERE id=1").fetchone()
        if row is None:
            return None
        return {
            "session_id": row["session_id"],
            "session_nonce": row["session_nonce"],
            "commitments": json.loads(row["commitments_json"]),
            "reveals": json.loads(row["reveals_json"]),
            "locked": bool(row["locked"]),
            "derived_seed_hex": row["derived_seed_hex"],
        }

    # --- Paper A / B batches & papers ---
    def save_paper_batch(
        self,
        variant: str,
        batch_meta: Dict[str, Any],
        papers: List[Dict[str, Any]],
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM generated_papers WHERE variant=?", (variant,))
            self._conn.execute(
                """
                INSERT INTO paper_batches (
                    variant, batch_id, session_id, centre_count, merkle_root,
                    merkle_signature_b64, locked, report_json, hmac_key_b64, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(variant) DO UPDATE SET
                    batch_id=excluded.batch_id,
                    session_id=excluded.session_id,
                    centre_count=excluded.centre_count,
                    merkle_root=excluded.merkle_root,
                    merkle_signature_b64=excluded.merkle_signature_b64,
                    locked=excluded.locked,
                    report_json=excluded.report_json,
                    hmac_key_b64=excluded.hmac_key_b64,
                    created_at=excluded.created_at
                """,
                (
                    variant,
                    batch_meta["batch_id"],
                    batch_meta["session_id"],
                    int(batch_meta["centre_count"]),
                    batch_meta["merkle_root"],
                    batch_meta["merkle_signature_b64"],
                    1 if batch_meta["locked"] else 0,
                    json.dumps(batch_meta["report"]),
                    batch_meta["hmac_key_b64"],
                    batch_meta["created_at"],
                ),
            )
            self._conn.executemany(
                """
                INSERT INTO generated_papers (
                    paper_id, variant, centre_id, session_id, policy_version,
                    question_ids_json, total_marks, average_difficulty,
                    topic_counts_json, setter_counts_json, difficulty_counts_json,
                    option_perm_commitments_json, perms_json, paper_fingerprint,
                    merkle_proof_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        p["paper_id"],
                        variant,
                        p["centre_id"],
                        p["session_id"],
                        p["policy_version"],
                        json.dumps(p["question_ids"]),
                        int(p["total_marks"]),
                        float(p["average_difficulty"]),
                        json.dumps(p["topic_counts"]),
                        json.dumps(p["setter_counts"]),
                        json.dumps(p["difficulty_counts"]),
                        json.dumps(p["option_perm_commitments"]),
                        json.dumps(p["perms"]),
                        p["paper_fingerprint"],
                        json.dumps(p["merkle_proof"]),
                        p["created_at"],
                    )
                    for p in papers
                ],
            )

    def load_paper_batches(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            batches = self._conn.execute("SELECT * FROM paper_batches").fetchall()
            result: Dict[str, Dict[str, Any]] = {}
            for b in batches:
                variant = b["variant"]
                papers = self._conn.execute(
                    "SELECT * FROM generated_papers WHERE variant=? ORDER BY centre_id ASC",
                    (variant,),
                ).fetchall()
                result[variant] = {
                    "batch_id": b["batch_id"],
                    "variant": variant,
                    "session_id": b["session_id"],
                    "centre_count": b["centre_count"],
                    "merkle_root": b["merkle_root"],
                    "merkle_signature_b64": b["merkle_signature_b64"],
                    "locked": bool(b["locked"]),
                    "report": json.loads(b["report_json"]),
                    "hmac_key_b64": b["hmac_key_b64"],
                    "created_at": b["created_at"],
                    "papers": [
                        {
                            "paper_id": r["paper_id"],
                            "variant": r["variant"],
                            "centre_id": r["centre_id"],
                            "session_id": r["session_id"],
                            "policy_version": r["policy_version"],
                            "question_ids": json.loads(r["question_ids_json"]),
                            "total_marks": r["total_marks"],
                            "average_difficulty": r["average_difficulty"],
                            "topic_counts": json.loads(r["topic_counts_json"]),
                            "setter_counts": json.loads(r["setter_counts_json"]),
                            "difficulty_counts": {int(k): v for k, v in json.loads(r["difficulty_counts_json"]).items()},
                            "option_perm_commitments": json.loads(r["option_perm_commitments_json"]),
                            "perms": json.loads(r["perms_json"]),
                            "paper_fingerprint": r["paper_fingerprint"],
                            "merkle_proof": json.loads(r["merkle_proof_json"]),
                            "created_at": r["created_at"],
                        }
                        for r in papers
                    ],
                }
            return result

    # --- Trustee approvals ---
    def save_trustee_approval(self, rec: Dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO trustee_approvals (
                    scope_key, trustee_id, paper_id, centre_id, merkle_root,
                    key_id, signature_b64, nonce, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["scope_key"],
                    rec["trustee_id"],
                    rec["paper_id"],
                    rec["centre_id"],
                    rec["merkle_root"],
                    rec["key_id"],
                    rec["signature_b64"],
                    rec["nonce"],
                    rec["created_at"],
                ),
            )

    def load_trustee_approvals(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM trustee_approvals ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def clear_trustee_approvals(self, scope_key: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM trustee_approvals WHERE scope_key = ?", (scope_key,))

    def clear_exam_cycle(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM paper_batches")
            self._conn.execute("DELETE FROM generated_papers")
            self._conn.execute("DELETE FROM centre_dispatch_records")
            self._conn.execute("DELETE FROM trustee_approvals")

    # --- Dispatch & Centre records ---
    def save_centre_dispatch_records(self, records: List[Dict[str, Any]]) -> None:
        with self._lock, self._conn:
            self._conn.executemany(
                """
                INSERT INTO centre_dispatch_records (
                    centre_id, centre_name, mode, paper_a_id, paper_b_id,
                    paper_a_fingerprint, paper_b_fingerprint, encryption_status,
                    trustee_approval_status, dispatch_status, ack_status, ack_timestamp,
                    last_verified_timestamp, merkle_verified, encryption_verified,
                    release_authorized, release_time_iso, bundle_a_json, bundle_b_json,
                    delivery_attempts, idempotency_key, last_error, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(centre_id) DO UPDATE SET
                    centre_name=excluded.centre_name,
                    mode=excluded.mode,
                    paper_a_id=excluded.paper_a_id,
                    paper_b_id=excluded.paper_b_id,
                    paper_a_fingerprint=excluded.paper_a_fingerprint,
                    paper_b_fingerprint=excluded.paper_b_fingerprint,
                    encryption_status=excluded.encryption_status,
                    trustee_approval_status=excluded.trustee_approval_status,
                    dispatch_status=excluded.dispatch_status,
                    ack_status=excluded.ack_status,
                    ack_timestamp=excluded.ack_timestamp,
                    last_verified_timestamp=excluded.last_verified_timestamp,
                    merkle_verified=excluded.merkle_verified,
                    encryption_verified=excluded.encryption_verified,
                    release_authorized=excluded.release_authorized,
                    release_time_iso=excluded.release_time_iso,
                    bundle_a_json=excluded.bundle_a_json,
                    bundle_b_json=excluded.bundle_b_json,
                    delivery_attempts=excluded.delivery_attempts,
                    idempotency_key=excluded.idempotency_key,
                    last_error=excluded.last_error,
                    updated_at=excluded.updated_at
                """,
                [
                    (
                        r["centre_id"],
                        r["centre_name"],
                        r["mode"],
                        r["paper_a_id"],
                        r["paper_b_id"],
                        r["paper_a_fingerprint"],
                        r["paper_b_fingerprint"],
                        r["encryption_status"],
                        r["trustee_approval_status"],
                        r["dispatch_status"],
                        r["ack_status"],
                        r["ack_timestamp"],
                        r["last_verified_timestamp"],
                        1 if r.get("merkle_verified") else 0,
                        1 if r.get("encryption_verified") else 0,
                        1 if r.get("release_authorized") else 0,
                        r["release_time_iso"],
                        r["bundle_a_json"],
                        r["bundle_b_json"],
                        int(r.get("delivery_attempts", 0)),
                        r.get("idempotency_key", ""),
                        r.get("last_error", ""),
                        _now_iso(),
                    )
                    for r in records
                ],
            )

    def load_centre_dispatch_records(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM centre_dispatch_records ORDER BY centre_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def load_centre_dispatch_record(self, centre_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM centre_dispatch_records WHERE centre_id=?", (centre_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_centre_verification(
        self,
        centre_id: str,
        merkle_verified: bool,
        encryption_verified: bool,
        release_authorized: bool,
        verified_timestamp: str,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE centre_dispatch_records
                SET merkle_verified=?, encryption_verified=?, release_authorized=?,
                    last_verified_timestamp=?, updated_at=?
                WHERE centre_id=?
                """,
                (
                    1 if merkle_verified else 0,
                    1 if encryption_verified else 0,
                    1 if release_authorized else 0,
                    verified_timestamp,
                    _now_iso(),
                    centre_id,
                ),
            )

    def mark_offline_token_used(self, token_hash: str, centre_id: str) -> bool:
        """Atomically record token hash; returns False if already used (replay)."""
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT token_hash FROM used_offline_tokens WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
            if existing is not None:
                return False
            self._conn.execute(
                "INSERT INTO used_offline_tokens (token_hash, centre_id, used_at) VALUES (?, ?, ?)",
                (token_hash, centre_id, _now_iso()),
            )
            return True

    def is_offline_token_used(self, token_hash: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT token_hash FROM used_offline_tokens WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
            return row is not None

    # --- Student CBT sessions ---
    def save_student_session(self, sess: Dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO student_sessions (
                    exam_session_id, centre_id, seat_id, student_id, variant, paper_id,
                    total_questions, started_at, expires_at_epoch, terminated,
                    answers_json, delivered_indices_json, violations_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(exam_session_id) DO UPDATE SET
                    terminated=excluded.terminated,
                    answers_json=excluded.answers_json,
                    delivered_indices_json=excluded.delivered_indices_json,
                    violations_json=excluded.violations_json,
                    updated_at=excluded.updated_at
                """,
                (
                    sess["exam_session_id"],
                    sess["centre_id"],
                    sess["seat_id"],
                    sess["student_id"],
                    sess["variant"],
                    sess["paper_id"],
                    int(sess["total_questions"]),
                    sess["started_at"],
                    int(sess["expires_at_epoch"]),
                    1 if sess.get("terminated") else 0,
                    json.dumps(sess.get("answers", {})),
                    json.dumps(sorted(list(sess.get("delivered_indices", [])))),
                    json.dumps(sess.get("violations", [])),
                    _now_iso(),
                ),
            )

    def load_student_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM student_sessions").fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                out.append(
                    {
                        "exam_session_id": r["exam_session_id"],
                        "centre_id": r["centre_id"],
                        "seat_id": r["seat_id"],
                        "student_id": r["student_id"],
                        "variant": r["variant"],
                        "paper_id": r["paper_id"],
                        "total_questions": r["total_questions"],
                        "started_at": r["started_at"],
                        "expires_at_epoch": r["expires_at_epoch"],
                        "terminated": bool(r["terminated"]),
                        "answers": {int(k): v for k, v in json.loads(r["answers_json"]).items()},
                        "delivered_indices": set(json.loads(r["delivered_indices_json"])),
                        "violations": json.loads(r["violations_json"]),
                    }
                )
            return out

    # --- Workflow config ---
    def set_config(self, key: str, value: Any) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO workflow_config (key, value_json, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (key, json.dumps(value), _now_iso()),
            )

    def get_config(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM workflow_config WHERE key=?", (key,)).fetchone()
            return json.loads(row["value_json"]) if row else default

    # --- Persistent Command Center live events (for SSE + reconnect replay) ---
    def append_live_event(
        self,
        event_id: str,
        event_type: str,
        module: str,
        summary: str,
        centre_id: str = "",
        paper_variant: str = "",
        payload: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        created_at = _now_iso()
        payload_json = json.dumps(payload or {}, sort_keys=True)
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO command_live_events (
                    event_id, event_type, module, summary, centre_id, paper_variant, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, event_type, module, summary, centre_id, paper_variant, payload_json, created_at),
            )
            if cur.rowcount == 0:
                return None
            seq_id = int(cur.lastrowid)
        return {
            "seq_id": seq_id,
            "event_id": event_id,
            "event_type": event_type,
            "module": module,
            "summary": summary,
            "centre_id": centre_id,
            "paper_variant": paper_variant,
            "payload": payload or {},
            "created_at": created_at,
        }

    def list_live_events_since(self, after_seq_id: int = 0, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq_id, event_id, event_type, module, summary, centre_id, paper_variant, payload_json, created_at
                FROM command_live_events
                WHERE seq_id > ?
                ORDER BY seq_id ASC
                LIMIT ?
                """,
                (int(after_seq_id), int(limit)),
            ).fetchall()
            return [
                {
                    "seq_id": int(r["seq_id"]),
                    "event_id": r["event_id"],
                    "event_type": r["event_type"],
                    "module": r["module"],
                    "summary": r["summary"],
                    "centre_id": r["centre_id"],
                    "paper_variant": r["paper_variant"],
                    "payload": json.loads(r["payload_json"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def get_latest_live_seq_id(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(seq_id), 0) AS m FROM command_live_events").fetchone()
            return int(row["m"]) if row else 0

    # --- PAPER TRACKER persistence ---
    def save_paper_tracker_agent(
        self,
        centre_id: str,
        device_id: str,
        public_key_pem: str,
        status: str = "ACTIVE",
        suspended_reason: str = "",
    ) -> None:
        now = _now_iso()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO paper_tracker_agents (
                    centre_id, device_id, public_key_pem, status, suspended_reason, last_heartbeat_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(centre_id) DO UPDATE SET
                    device_id=excluded.device_id,
                    public_key_pem=excluded.public_key_pem,
                    status=excluded.status,
                    suspended_reason=excluded.suspended_reason,
                    last_heartbeat_at=excluded.last_heartbeat_at,
                    updated_at=excluded.updated_at
                """,
                (centre_id, device_id, public_key_pem, status, suspended_reason, now, now),
            )

    def get_paper_tracker_agent(self, centre_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM paper_tracker_agents WHERE centre_id=?", (centre_id,)).fetchone()
            return dict(row) if row else None

    def list_paper_tracker_agents(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM paper_tracker_agents ORDER BY centre_id ASC").fetchall()
            return [dict(r) for r in rows]

    def update_paper_tracker_agent_status(self, centre_id: str, status: str, reason: str = "") -> None:
        now = _now_iso()
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE paper_tracker_agents SET status=?, suspended_reason=?, updated_at=? WHERE centre_id=?",
                (status, reason, now, centre_id),
            )

    def insert_paper_tracker_alert(self, alert: Dict[str, Any]) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO paper_tracker_alerts (
                    alert_id, centre_id, exam_id, paper_variant, paper_id, event_type,
                    category, severity, action_taken, verification_status, device_id,
                    occurred_at, received_at, evidence_json, signature_b64,
                    investigation_status, investigation_notes, investigated_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_id"],
                    alert["centre_id"],
                    alert.get("exam_id", ""),
                    alert.get("paper_variant", "NONE"),
                    alert.get("paper_id", ""),
                    alert["event_type"],
                    alert["category"],
                    alert["severity"],
                    alert["action_taken"],
                    alert["verification_status"],
                    alert.get("device_id", ""),
                    alert["occurred_at"],
                    alert["received_at"],
                    json.dumps(alert.get("evidence", {}), sort_keys=True),
                    alert.get("signature_b64", ""),
                    alert.get("investigation_status", "OPEN"),
                    alert.get("investigation_notes", ""),
                    alert.get("investigated_by", ""),
                ),
            )
            return cur.rowcount > 0

    def list_paper_tracker_alerts(
        self,
        centre_id: str = "",
        paper_variant: str = "",
        severity: str = "",
        since_iso: str = "",
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if centre_id:
            clauses.append("UPPER(centre_id) LIKE ?")
            params.append(f"%{centre_id.strip().upper()}%")
        if paper_variant and paper_variant.upper() in ("A", "B", "NONE"):
            clauses.append("UPPER(paper_variant) = ?")
            params.append(paper_variant.upper())
        if severity:
            clauses.append("UPPER(severity) = ?")
            params.append(severity.strip().upper())
        if since_iso:
            clauses.append("received_at >= ?")
            params.append(since_iso)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM paper_tracker_alerts {where} ORDER BY id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["evidence"] = json.loads(d.pop("evidence_json", "{}"))
                out.append(d)
            return out

    def update_paper_tracker_alert_investigation(
        self,
        alert_id: str,
        status: str,
        notes: str,
        actor_id: str,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE paper_tracker_alerts
                SET investigation_status=?, investigation_notes=?, investigated_by=?
                WHERE alert_id=?
                """,
                (status, notes, actor_id, alert_id),
            )
            if cur.rowcount == 0:
                return None
            row = self._conn.execute("SELECT * FROM paper_tracker_alerts WHERE alert_id=?", (alert_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["evidence"] = json.loads(d.pop("evidence_json", "{}"))
            return d

    def close(self) -> None:
        with self._lock:
            self._conn.close()
