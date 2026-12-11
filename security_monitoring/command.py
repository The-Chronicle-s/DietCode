"""GHOST COMMAND: Central monitoring, incident management, dashboard, and notification APIs."""

from abc import ABC, abstractmethod
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from auth_access import AccessController, Role, SessionRecord, TokenClaims
from network_security import SecurityGateway

from .audit_store import TamperEvidentAuditStore
from .correlator import CrossModuleCorrelator
from .models import (
    AuditVerificationReport,
    IncidentSeverity,
    IncidentStatus,
    NormalizedSecurityEvent,
    SecurityIncident,
)


VALID_SOURCE_MODULES = frozenset(
    {
        "M1_NETWORK",
        "M2_AUTH",
        "M3_DATABASE",
        "M4_KMS",
        "M5_HARDWARE",
        "M6_INSIDER",
        "M7_GENERATION",
        "M8_FORENSICS",
    }
)


class NotificationAdapter(ABC):
    """Abstract notification interface for external SIEM/PagerDuty/Webhook adapters."""

    @abstractmethod
    def notify(self, incident: SecurityIncident) -> None:
        """Send an incident notification."""


class LocalTestNotificationAdapter(NotificationAdapter):
    """LOCAL TEST ADAPTER ONLY (in-memory capture; requires external SIEM/Webhook in production)."""

    def __init__(self) -> None:
        self.sent_notifications: List[Dict[str, Any]] = []

    def notify(self, incident: SecurityIncident) -> None:
        self.sent_notifications.append(
            {
                "incident_id": incident.incident_id,
                "severity": incident.severity.value,
                "rule_id": incident.rule_id,
                "affected_modules": list(incident.affected_modules),
                "affected_centres": list(incident.affected_centres),
            }
        )


class GhostCommandEngine:
    """Central monitoring and incident-response engine across Modules 1-8."""

    def __init__(
        self,
        audit_store: TamperEvidentAuditStore,
        access_controller: AccessController,
        gateway: SecurityGateway,
        correlator: Optional[CrossModuleCorrelator] = None,
        notifier: Optional[NotificationAdapter] = None,
    ) -> None:
        self._store = audit_store
        self._access = access_controller
        self._gateway = gateway
        self._correlator = correlator or CrossModuleCorrelator()
        self._notifier = notifier or LocalTestNotificationAdapter()

    def _authorize_operator(self, claims: TokenClaims, session: Optional[SessionRecord]) -> None:
        if claims.role == Role.AUDITOR:
            self._access.authorize_audit_read(claims, session)
        else:
            self._access.authorize_admin_operation(claims, session)

    def ingest_event(
        self,
        event_id: str,
        source_module: str,
        category: str,
        severity: IncidentSeverity,
        action: str,
        result: str,
        correlation_id: str,
        actor_id: str = "",
        role: str = "",
        centre_id: str = "",
        device_id: str = "",
        paper_id: str = "",
        source_timestamp_iso: Optional[str] = None,
        timestamp_trusted: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> tuple[NormalizedSecurityEvent, List[SecurityIncident]]:
        if not event_id or source_module not in VALID_SOURCE_MODULES:
            raise ValueError(f"Invalid event_id or source_module: {source_module}")

        ts_iso = source_timestamp_iso or datetime.now(timezone.utc).isoformat()
        ts_source = "TRUSTED_INTERNAL" if timestamp_trusted else "CLIENT_UNTRUSTED"

        ev, is_new = self._store.ingest_event(
            event_id=event_id,
            source_timestamp_iso=ts_iso,
            timestamp_source=ts_source,
            source_module=source_module,
            category=category,
            severity=severity,
            actor_id=actor_id,
            role=role,
            centre_id=centre_id,
            device_id=device_id,
            paper_id=paper_id,
            action=action,
            result=result,
            correlation_id=correlation_id,
            metadata=metadata,
        )
        if not is_new:
            return ev, []

        incidents = self._correlator.correlate(ev)
        for inc in incidents:
            if inc.severity in (IncidentSeverity.HIGH, IncidentSeverity.CRITICAL):
                self._notifier.notify(inc)
        return ev, incidents

    def query_events(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        source_module: Optional[str] = None,
        severity: Optional[IncidentSeverity] = None,
        centre_id: Optional[str] = None,
        start_iso: Optional[str] = None,
        end_iso: Optional[str] = None,
    ) -> List[NormalizedSecurityEvent]:
        self._authorize_operator(claims, session)
        return self._store.query_events(
            source_module=source_module,
            severity=severity,
            centre_id=centre_id,
            start_iso=start_iso,
            end_iso=end_iso,
        )

    def export_audit_records(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
    ) -> List[Dict[str, Any]]:
        self._authorize_operator(claims, session)
        events = self._store.query_events()
        self._gateway.logger.log_event(
            event_type="central_audit_exported",
            severity="INFO",
            action="ALLOW",
            client_ip="internal-command",
            method="EXPORT",
            path="/internal/command/export",
            reason=f"Exported {len(events)} audit records",
            details={"actor_id": claims.user_id, "count": len(events)},
        )
        return [asdict(e) for e in events]

    def list_incidents(
        self, claims: TokenClaims, session: Optional[SessionRecord]
    ) -> List[SecurityIncident]:
        self._authorize_operator(claims, session)
        return self._correlator.list_incidents()

    def incident_summary(
        self, claims: TokenClaims, session: Optional[SessionRecord]
    ) -> Dict[str, int]:
        self._authorize_operator(claims, session)
        summary: Dict[str, int] = {s.value: 0 for s in IncidentSeverity}
        for inc in self._correlator.list_incidents():
            summary[inc.severity.value] += 1
        return summary

    def update_incident(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        incident_id: str,
        new_status: IncidentStatus,
        resolution_notes: str = "",
        assigned_investigator: Optional[str] = None,
    ) -> SecurityIncident:
        self._authorize_operator(claims, session)
        inc = self._correlator.get_incident(incident_id)
        if inc is None:
            raise KeyError(f"Incident not found: {incident_id}")
        inc.status = new_status
        if resolution_notes:
            inc.resolution_notes = resolution_notes
        if assigned_investigator:
            inc.assigned_investigator = assigned_investigator

        # Log incident update without altering original audit events
        self._gateway.logger.log_event(
            event_type="incident_updated",
            severity="INFO",
            action="UPDATE",
            client_ip="internal-command",
            method="INCIDENT",
            path=f"/internal/incidents/{incident_id}",
            reason=f"Incident {incident_id} -> {new_status.value}",
            details={"actor_id": claims.user_id, "status": new_status.value},
        )
        return inc

    def verify_audit(self) -> AuditVerificationReport:
        return self._store.verify_integrity()
