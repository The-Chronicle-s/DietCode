"""Alert management and tamper-evident hash-chained evidence preservation."""

import base64
import hashlib
import json
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional

from auth_access import AccessController, Role, SessionRecord, TokenClaims
from crypto_security import AdvancedKMSProvider
from network_security import SecurityGateway

from .detector import InsiderThreatDetector
from .models import ActivityEvent, AlertStatus, RiskAssessment, SecurityAlert, Severity


@dataclass(frozen=True)
class EvidenceRecord:
    """Immutable hash-chained (and optionally Ed25519-signed) incident evidence entry."""

    seq: int
    timestamp_iso: str
    kind: str  # "ALERT_CREATED" or "ALERT_REVIEWED"
    alert_id: str
    actor_id: str
    summary: str
    prev_hash: str
    record_hash: str
    signature_b64: str = ""


class AlertAndEvidenceManager:
    """Manages alerts, false-positive resolution, and tamper-evident evidence chains."""

    DOMAIN_EVIDENCE = "ghostpaper.evidence.checkpoint.v1"

    def __init__(
        self,
        detector: InsiderThreatDetector,
        gateway: SecurityGateway,
        access_controller: AccessController,
        kms: Optional[AdvancedKMSProvider] = None,
        evidence_signing_key_id: Optional[str] = None,
        evidence_signer_actor_id: Optional[str] = None,
        alert_threshold: int = 25,
    ) -> None:
        self._detector = detector
        self._gateway = gateway
        self._access = access_controller
        self._kms = kms
        self._sig_key_id = evidence_signing_key_id
        self._sig_actor_id = evidence_signer_actor_id
        self._alert_threshold = alert_threshold
        self._lock = threading.Lock()
        self._alerts: Dict[str, SecurityAlert] = {}
        self._evidence: List[EvidenceRecord] = []
        self._last_hash = "0" * 64

    def _append_evidence(self, kind: str, alert_id: str, actor_id: str, summary: str) -> EvidenceRecord:
        ts_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            seq = len(self._evidence) + 1
            prev_hash = self._last_hash
            payload = f"{seq}|{ts_iso}|{kind}|{alert_id}|{actor_id}|{summary}|{prev_hash}".encode("utf-8")
            rec_hash = hashlib.sha256(payload).hexdigest()

            sig_b64 = ""
            if self._kms and self._sig_key_id and self._sig_actor_id:
                sig = self._kms.sign(
                    key_id=self._sig_key_id,
                    actor_id=self._sig_actor_id,
                    domain=self.DOMAIN_EVIDENCE,
                    message=rec_hash.encode("ascii"),
                )
                sig_b64 = base64.b64encode(sig).decode("ascii")

            rec = EvidenceRecord(
                seq=seq,
                timestamp_iso=ts_iso,
                kind=kind,
                alert_id=alert_id,
                actor_id=actor_id,
                summary=summary,
                prev_hash=prev_hash,
                record_hash=rec_hash,
                signature_b64=sig_b64,
            )
            self._evidence.append(rec)
            self._last_hash = rec_hash
            return rec

    def process_event(self, event: ActivityEvent) -> tuple[RiskAssessment, Optional[SecurityAlert]]:
        assessment = self._detector.evaluate(event)
        if assessment.score < self._alert_threshold:
            return assessment, None

        alert_id = f"ALT-{secrets.token_hex(6)}"
        now_iso = datetime.now(timezone.utc).isoformat()
        alert = SecurityAlert(
            alert_id=alert_id,
            created_at_iso=now_iso,
            event_id=event.event_id,
            assessment=assessment,
            status=AlertStatus.OPEN,
        )
        with self._lock:
            self._alerts[alert_id] = alert

        rules_str = ", ".join(r.rule_id for r in assessment.triggered_rules)
        self._append_evidence(
            kind="ALERT_CREATED",
            alert_id=alert_id,
            actor_id=event.actor_id,
            summary=f"severity={assessment.severity.value} score={assessment.score} rules=[{rules_str}]",
        )
        self._gateway.logger.log_event(
            event_type="insider_threat_alert",
            severity=assessment.severity.value,
            action="ALERT",
            client_ip="internal-ids",
            method="BEHAVIOUR",
            path=f"/internal/resource/{event.resource_id or 'none'}",
            reason=f"Risk score {assessment.score} ({rules_str})",
            details={
                "alert_id": alert_id,
                "actor_id": event.actor_id,
                "device_id": event.device_id,
                "score": assessment.score,
                "rules": [r.rule_id for r in assessment.triggered_rules],
            },
        )
        return assessment, alert

    def list_alerts(self, claims: TokenClaims, session: Optional[SessionRecord]) -> List[SecurityAlert]:
        if claims.role == Role.AUDITOR:
            self._access.authorize_audit_read(claims, session)
        else:
            self._access.authorize_admin_operation(claims, session)
        with self._lock:
            return list(self._alerts.values())

    def review_alert(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        alert_id: str,
        new_status: AlertStatus,
        notes: str,
    ) -> SecurityAlert:
        if claims.role == Role.AUDITOR:
            self._access.authorize_audit_read(claims, session)
        else:
            self._access.authorize_admin_operation(claims, session)

        with self._lock:
            alert = self._alerts.get(alert_id)
            if alert is None:
                raise KeyError(f"Alert not found: {alert_id}")
            alert.status = new_status
            alert.reviewed_by = claims.user_id
            alert.resolution_notes = notes

        self._append_evidence(
            kind="ALERT_REVIEWED",
            alert_id=alert_id,
            actor_id=claims.user_id,
            summary=f"status={new_status.value} notes={notes[:120]}",
        )
        self._gateway.logger.log_event(
            event_type="insider_threat_alert_reviewed",
            severity="INFO",
            action="REVIEW",
            client_ip="internal-ids",
            method="REVIEW",
            path=f"/internal/alerts/{alert_id}",
            reason=f"Alert {alert_id} marked {new_status.value}",
            details={"reviewer": claims.user_id, "status": new_status.value},
        )
        return alert

    def verify_evidence_chain(self) -> bool:
        with self._lock:
            records = list(self._evidence)

        expected_prev = "0" * 64
        for rec in records:
            if rec.prev_hash != expected_prev:
                return False
            payload = (
                f"{rec.seq}|{rec.timestamp_iso}|{rec.kind}|{rec.alert_id}|"
                f"{rec.actor_id}|{rec.summary}|{rec.prev_hash}"
            ).encode("utf-8")
            expected_hash = hashlib.sha256(payload).hexdigest()
            if rec.record_hash != expected_hash:
                return False
            if rec.signature_b64 and self._kms and self._sig_key_id:
                sig = base64.b64decode(rec.signature_b64)
                if not self._kms.verify(
                    key_id=self._sig_key_id,
                    domain=self.DOMAIN_EVIDENCE,
                    message=rec.record_hash.encode("ascii"),
                    signature=sig,
                ):
                    return False
            expected_prev = rec.record_hash
        return True

    def get_evidence_records(self) -> List[EvidenceRecord]:
        with self._lock:
            return list(self._evidence)
