"""PAPER TRACKER: Real-Time Paper Security Monitoring & Centre-Side Monitoring Agent."""

import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from crypto_security.primitives import (
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
)
from security_monitoring import GhostCommandEngine, IncidentSeverity

from .persistence import WorkflowDatabase


DOMAIN_PAPER_TRACKER = "ghostpaper.paper_tracker.v1"

_BLOCKED_EVIDENCE_KEYS = {
    "question_text",
    "options",
    "option_a",
    "option_b",
    "option_c",
    "option_d",
    "correct_answer",
    "correct_option",
    "explanation",
    "password",
    "password_hash",
    "access_token",
    "refresh_token",
    "private_key",
    "private_key_pem",
    "secret",
    "secret_hex",
    "share",
    "dek",
    "kek",
    "hmac_key_b64",
    "key_material",
    "decrypted_paper",
}

_CRITICAL_DEVICE_SUSPEND_EVENTS = {
    "PACKAGE_TAMPER_DETECTED",
    "FINGERPRINT_MISMATCH",
    "PROTECTED_STORAGE_MODIFIED",
    "DEVICE_IDENTITY_MISMATCH",
    "CLOCK_ROLLBACK_OR_TIME_FAILURE",
    "INVALID_SIGNATURE",
}


class PaperTrackerError(Exception):
    """Base error for Paper Tracker validation/security failures."""


class PaperTrackerAuthError(PaperTrackerError):
    """Raised when an agent signature or centre binding is invalid."""


class PaperTrackerReplayError(PaperTrackerError):
    """Raised when a duplicate/replayed alert_id is submitted."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_evidence(evidence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Remove any confidential question content, credentials, or key material."""
    clean: Dict[str, Any] = {}
    for k, v in (evidence or {}).items():
        if str(k).lower() in _BLOCKED_EVIDENCE_KEYS:
            continue
        if isinstance(v, dict):
            clean[k] = sanitize_evidence(v)
        else:
            clean[k] = v
    return clean


def canonical_tracker_payload(event: Dict[str, Any]) -> bytes:
    """Canonical bytes signed by CentrePaperTrackerAgent."""
    doc = {
        "domain": DOMAIN_PAPER_TRACKER,
        "alert_id": str(event.get("alert_id", "")),
        "centre_id": str(event.get("centre_id", "")),
        "exam_id": str(event.get("exam_id", "")),
        "paper_variant": str(event.get("paper_variant", "NONE")),
        "paper_id": str(event.get("paper_id", "")),
        "event_type": str(event.get("event_type", "")),
        "category": str(event.get("category", "")),
        "severity": str(event.get("severity", "INFO")),
        "action_taken": str(event.get("action_taken", "LOGGED")),
        "device_id": str(event.get("device_id", "")),
        "occurred_at": str(event.get("occurred_at", "")),
        "evidence": sanitize_evidence(event.get("evidence", {})),
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CentrePaperTrackerAgent:
    """
    Centre-side security monitoring agent.

    Monitors:
    - Protected paper storage files (SHA-256 integrity checks for modification/replacement/deletion)
    - Application-level access, decryption, time-window, and export/copy events
    - Local SQLite queue during network outages, with ordered forwarding upon reconnect
    """

    def __init__(
        self,
        centre_id: str,
        device_id: str,
        queue_db_path: str,
        private_key_pem: Optional[bytes] = None,
        public_key_pem: Optional[bytes] = None,
    ) -> None:
        self.centre_id = centre_id
        self.device_id = device_id
        self.queue_db_path = queue_db_path
        if private_key_pem and public_key_pem:
            self._private_key_pem = private_key_pem
            pub_bytes = public_key_pem
        else:
            self._private_key_pem, pub_bytes = generate_ed25519_keypair()
        self.public_key_pem = pub_bytes.decode("ascii")
        self._lock = threading.Lock()
        self._watched_files: Dict[str, str] = {}
        self.network_available = True

        os.makedirs(os.path.dirname(os.path.abspath(queue_db_path)), exist_ok=True)
        self._qconn = sqlite3.connect(queue_db_path, check_same_thread=False)
        self._qconn.row_factory = sqlite3.Row
        with self._qconn:
            self._qconn.execute(
                """
                CREATE TABLE IF NOT EXISTS queued_tracker_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL UNIQUE,
                    event_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def watch_protected_file(self, file_path: str, expected_sha256: Optional[str] = None) -> str:
        """Register a protected paper file for SHA-256 integrity monitoring."""
        if expected_sha256 is None:
            with open(file_path, "rb") as f:
                expected_sha256 = hashlib.sha256(f.read()).hexdigest()
        with self._lock:
            self._watched_files[os.path.abspath(file_path)] = expected_sha256
        return expected_sha256

    def create_signed_event(
        self,
        *,
        event_type: str,
        category: str,
        severity: str,
        action_taken: str,
        exam_id: str = "",
        paper_variant: str = "NONE",
        paper_id: str = "",
        evidence: Optional[Dict[str, Any]] = None,
        alert_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ev = {
            "alert_id": alert_id or f"PT-{self.centre_id}-{time.time_ns()}",
            "centre_id": self.centre_id,
            "exam_id": exam_id,
            "paper_variant": paper_variant,
            "paper_id": paper_id,
            "event_type": event_type,
            "category": category,
            "severity": severity,
            "action_taken": action_taken,
            "device_id": self.device_id,
            "occurred_at": _now_iso(),
            "evidence": sanitize_evidence(evidence),
        }
        sig = ed25519_sign(self._private_key_pem, DOMAIN_PAPER_TRACKER, canonical_tracker_payload(ev))
        ev["signature_b64"] = base64.b64encode(sig).decode("ascii")
        return ev

    def enqueue_event(self, event: Dict[str, Any]) -> None:
        with self._lock, self._qconn:
            self._qconn.execute(
                "INSERT OR IGNORE INTO queued_tracker_events (alert_id, event_json, created_at) VALUES (?, ?, ?)",
                (event["alert_id"], json.dumps(event, sort_keys=True), _now_iso()),
            )

    def pending_queue_count(self) -> int:
        with self._lock:
            row = self._qconn.execute("SELECT COUNT(*) AS c FROM queued_tracker_events").fetchone()
            return int(row["c"]) if row else 0

    def emit_event(
        self,
        send_fn: Optional[Callable[[Dict[str, Any]], Any]] = None,
        **kwargs: Any,
    ) -> Tuple[Dict[str, Any], bool]:
        """Sign an event; send immediately if online, else queue locally."""
        ev = self.create_signed_event(**kwargs)
        if not self.network_available or send_fn is None:
            self.enqueue_event(ev)
            return ev, False
        try:
            send_fn(ev)
            return ev, True
        except Exception:
            self.enqueue_event(ev)
            return ev, False

    def flush_queue(self, send_fn: Callable[[Dict[str, Any]], Any]) -> int:
        """Forward all locally queued events in order after network reconnection."""
        if not self.network_available:
            return 0
        with self._lock:
            rows = self._qconn.execute(
                "SELECT seq, alert_id, event_json FROM queued_tracker_events ORDER BY seq ASC"
            ).fetchall()
        sent = 0
        for r in rows:
            ev = json.loads(r["event_json"])
            send_fn(ev)
            with self._lock, self._qconn:
                self._qconn.execute("DELETE FROM queued_tracker_events WHERE seq=?", (r["seq"],))
            sent += 1
        return sent

    def scan_protected_storage(
        self,
        send_fn: Optional[Callable[[Dict[str, Any]], Any]] = None,
        exam_id: str = "",
    ) -> List[Dict[str, Any]]:
        """Verify SHA-256 hashes of watched protected paper files; emit alerts on mismatch/deletion."""
        with self._lock:
            items = list(self._watched_files.items())
        detected: List[Dict[str, Any]] = []
        for path, expected_hash in items:
            if not os.path.exists(path):
                ev, _ = self.emit_event(
                    send_fn=send_fn,
                    event_type="PROTECTED_STORAGE_MODIFIED",
                    category="FILE_HANDLING",
                    severity="CRITICAL",
                    action_taken="BLOCKED",
                    exam_id=exam_id,
                    evidence={"file": os.path.basename(path), "reason": "Protected file missing or moved"},
                )
                detected.append(ev)
                continue
            with open(path, "rb") as f:
                actual = hashlib.sha256(f.read()).hexdigest()
            if actual != expected_hash:
                ev, _ = self.emit_event(
                    send_fn=send_fn,
                    event_type="PACKAGE_TAMPER_DETECTED",
                    category="PAPER_INTEGRITY",
                    severity="CRITICAL",
                    action_taken="BLOCKED",
                    exam_id=exam_id,
                    evidence={
                        "file": os.path.basename(path),
                        "expected_sha256_prefix": expected_hash[:16],
                        "actual_sha256_prefix": actual[:16],
                    },
                )
                detected.append(ev)
        return detected

    def close(self) -> None:
        with self._lock:
            self._qconn.close()


class PaperTrackerService:
    """Central backend PAPER TRACKER verification, persistence, and alert dispatcher."""

    def __init__(
        self,
        db: WorkflowDatabase,
        command: GhostCommandEngine,
        kms: Any,
        publish_live_fn: Optional[Callable[..., Any]] = None,
    ) -> None:
        self._db = db
        self._command = command
        self._kms = kms
        self._publish_live = publish_live_fn

    def register_agent(self, centre_id: str, device_id: str, public_key_pem: str) -> Dict[str, Any]:
        if "BEGIN PUBLIC KEY" not in public_key_pem:
            raise PaperTrackerAuthError("Invalid Ed25519 public key PEM")
        self._db.save_paper_tracker_agent(centre_id, device_id, public_key_pem, status="ACTIVE")
        return self._db.get_paper_tracker_agent(centre_id) or {}

    def is_device_suspended(self, centre_id: str) -> Tuple[bool, str]:
        ag = self._db.get_paper_tracker_agent(centre_id)
        if ag and ag.get("status") == "SUSPENDED":
            return True, ag.get("suspended_reason", "Suspended by Paper Tracker policy")
        return False, ""

    def _map_severity(self, sev: str) -> IncidentSeverity:
        s = sev.upper()
        if s == "CRITICAL":
            return IncidentSeverity.CRITICAL
        if s == "HIGH":
            return IncidentSeverity.HIGH
        if s == "MEDIUM":
            return IncidentSeverity.MEDIUM
        return IncidentSeverity.LOW

    def _persist_and_notify(self, alert: Dict[str, Any], source_module: str = "M5_HARDWARE") -> Dict[str, Any]:
        inserted = self._db.insert_paper_tracker_alert(alert)
        if not inserted:
            raise PaperTrackerReplayError(f"Duplicate or replayed Paper Tracker alert_id: {alert['alert_id']}")

        # Policy response for critical integrity/device/time alerts: suspend device only (do NOT fail whole exam or activate Paper B)
        if alert["severity"] == "CRITICAL" and alert["event_type"] in _CRITICAL_DEVICE_SUSPEND_EVENTS:
            if self._db.get_paper_tracker_agent(alert["centre_id"]):
                self._db.update_paper_tracker_agent_status(
                    alert["centre_id"],
                    "SUSPENDED",
                    f"{alert['event_type']} ({alert['alert_id']})",
                )
                alert["action_taken"] = "DEVICE_SUSPENDED"

        self._command.ingest_event(
            event_id=f"pt-{alert['alert_id']}",
            source_module=source_module,
            category=f"PAPER_TRACKER_{alert['category']}",
            severity=self._map_severity(alert["severity"]),
            action=alert["event_type"].lower(),
            result="BLOCK" if alert["action_taken"] in ("BLOCKED", "DEVICE_SUSPENDED") else "ALLOW",
            correlation_id=alert["alert_id"],
            centre_id=alert["centre_id"],
            paper_id=alert.get("paper_id") or "",
            device_id=alert.get("device_id") or "",
            metadata={
                "paper_variant": alert.get("paper_variant", "NONE"),
                "verification_status": alert["verification_status"],
                "action_taken": alert["action_taken"],
                "evidence": alert.get("evidence", {}),
            },
        )
        if self._publish_live is not None:
            self._publish_live(
                "paper_tracker_alert",
                "PAPER_TRACKER",
                f"[{alert['severity']}] {alert['event_type']} at {alert['centre_id']} ({alert['action_taken']})",
                event_id=f"live-{alert['alert_id']}",
                centre_id=alert["centre_id"],
                paper_variant=alert.get("paper_variant", "NONE"),
                payload={
                    "alert_id": alert["alert_id"],
                    "event_type": alert["event_type"],
                    "category": alert["category"],
                    "severity": alert["severity"],
                    "action_taken": alert["action_taken"],
                    "verification_status": alert["verification_status"],
                    "device_id": alert.get("device_id", ""),
                    "occurred_at": alert["occurred_at"],
                    "received_at": alert["received_at"],
                },
            )
        return alert

    def ingest_signed_centre_event(
        self,
        event: Dict[str, Any],
        expected_centre_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        cid = str(event.get("centre_id", "")).strip()
        if not cid:
            raise PaperTrackerAuthError("Missing centre_id in Paper Tracker event")
        if expected_centre_id and cid != expected_centre_id:
            raise PaperTrackerAuthError(f"Centre identity mismatch: authenticated {expected_centre_id} cannot submit for {cid}")

        ag = self._db.get_paper_tracker_agent(cid)
        if ag is None:
            raise PaperTrackerAuthError(f"Unregistered Paper Tracker agent for centre {cid}")

        sig_b64 = str(event.get("signature_b64", ""))
        if not sig_b64:
            raise PaperTrackerAuthError("Missing Ed25519 signature on Paper Tracker event")

        try:
            sig_bytes = base64.b64decode(sig_b64)
            ok = ed25519_verify(
                ag["public_key_pem"].encode("ascii"),
                DOMAIN_PAPER_TRACKER,
                canonical_tracker_payload(event),
                sig_bytes,
            )
            if not ok:
                raise PaperTrackerAuthError(f"Invalid Paper Tracker event signature for {cid}")
        except PaperTrackerAuthError:
            raise
        except Exception as exc:
            raise PaperTrackerAuthError(f"Invalid Paper Tracker event signature for {cid}") from exc

        alert = {
            "alert_id": str(event.get("alert_id") or f"PT-{cid}-{time.time_ns()}"),
            "centre_id": cid,
            "exam_id": str(event.get("exam_id", "")),
            "paper_variant": str(event.get("paper_variant", "NONE")),
            "paper_id": str(event.get("paper_id", "")),
            "event_type": str(event.get("event_type", "UNKNOWN_EVENT")),
            "category": str(event.get("category", "PAPER_ACCESS")),
            "severity": str(event.get("severity", "MEDIUM")).upper(),
            "action_taken": str(event.get("action_taken", "LOGGED")),
            "verification_status": "VERIFIED",
            "device_id": str(event.get("device_id", ag["device_id"])),
            "occurred_at": str(event.get("occurred_at") or _now_iso()),
            "received_at": _now_iso(),
            "evidence": sanitize_evidence(event.get("evidence", {})),
            "signature_b64": sig_b64,
            "investigation_status": "OPEN",
        }
        return self._persist_and_notify(alert, source_module="M5_HARDWARE")

    def record_backend_event(
        self,
        *,
        centre_id: str,
        event_type: str,
        category: str,
        severity: str,
        action_taken: str,
        exam_id: str = "",
        paper_variant: str = "NONE",
        paper_id: str = "",
        device_id: str = "",
        evidence: Optional[Dict[str, Any]] = None,
        verification_status: str = "VERIFIED",
        source_module: str = "M1_NETWORK",
    ) -> Dict[str, Any]:
        now = _now_iso()
        alert_id = f"PT-BE-{centre_id or 'GLOBAL'}-{time.time_ns()}"
        draft = {
            "alert_id": alert_id,
            "centre_id": centre_id or "GLOBAL",
            "exam_id": exam_id,
            "paper_variant": paper_variant,
            "paper_id": paper_id,
            "event_type": event_type,
            "category": category,
            "severity": severity.upper(),
            "action_taken": action_taken,
            "verification_status": verification_status,
            "device_id": device_id,
            "occurred_at": now,
            "received_at": now,
            "evidence": sanitize_evidence(evidence),
            "investigation_status": "OPEN" if severity.upper() in ("HIGH", "CRITICAL", "MEDIUM") else "RESOLVED",
        }
        sig = self._kms.sign("k-cmd", "u-adm-1", DOMAIN_PAPER_TRACKER, canonical_tracker_payload(draft))
        draft["signature_b64"] = base64.b64encode(sig).decode("ascii")
        return self._persist_and_notify(draft, source_module=source_module)

    def get_overview(
        self,
        centre_id: str = "",
        paper_variant: str = "",
        severity: str = "",
        since_iso: str = "",
        limit: int = 200,
    ) -> Dict[str, Any]:
        all_alerts = self._db.list_paper_tracker_alerts(limit=1000)
        filtered = self._db.list_paper_tracker_alerts(
            centre_id=centre_id,
            paper_variant=paper_variant,
            severity=severity,
            since_iso=since_iso,
            limit=limit,
        )
        agents = self._db.list_paper_tracker_agents()
        suspicious_alerts = [a for a in all_alerts if a["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]
        critical_alerts = [a for a in all_alerts if a["severity"] == "CRITICAL"]
        suspicious_centres = sorted({a["centre_id"] for a in suspicious_alerts if a["centre_id"] != "GLOBAL"})
        suspended_centres = [a["centre_id"] for a in agents if a["status"] == "SUSPENDED"]
        return {
            "monitoring_status": "ACTIVE",
            "total_alerts": len(suspicious_alerts),
            "total_events_recorded": len(all_alerts),
            "critical_alerts": len(critical_alerts),
            "centres_with_suspicious_activity": len(suspicious_centres),
            "suspicious_centre_ids": suspicious_centres,
            "suspended_centre_ids": suspended_centres,
            "registered_agents": len(agents),
            "alerts": filtered,
        }

    def investigate_alert(
        self,
        alert_id: str,
        new_status: str,
        notes: str,
        actor_id: str,
        restore_device: bool = False,
    ) -> Optional[Dict[str, Any]]:
        updated = self._db.update_paper_tracker_alert_investigation(alert_id, new_status, notes, actor_id)
        if updated and restore_device and updated["centre_id"]:
            if self._db.get_paper_tracker_agent(updated["centre_id"]):
                self._db.update_paper_tracker_agent_status(updated["centre_id"], "ACTIVE", "")
        if updated and self._publish_live is not None:
            self._publish_live(
                "paper_tracker_investigated",
                "PAPER_TRACKER",
                f"Alert {alert_id} updated to {new_status}",
                centre_id=updated["centre_id"],
                paper_variant=updated.get("paper_variant", "NONE"),
                payload={"alert_id": alert_id, "investigation_status": new_status, "restore_device": restore_device},
            )
        return updated
