"""Cross-module rule-based event correlation, deduplication, and escalation."""

import secrets
import threading
from collections import defaultdict
from typing import Dict, List, Optional, Set

from .models import IncidentSeverity, IncidentStatus, NormalizedSecurityEvent, SecurityIncident


class CrossModuleCorrelator:
    """Correlates normalized events across Modules 1-8 into explainable incidents."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._actor_events: Dict[str, List[NormalizedSecurityEvent]] = defaultdict(list)
        self._centre_events: Dict[str, List[NormalizedSecurityEvent]] = defaultdict(list)
        self._active_incidents: Dict[str, SecurityIncident] = {}
        self._all_incidents: Dict[str, SecurityIncident] = {}

    def _upsert_incident(
        self,
        rule_id: str,
        correlation_key: str,
        severity: IncidentSeverity,
        events: List[NormalizedSecurityEvent],
        explanation: str,
        recommended_response: str,
    ) -> SecurityIncident:
        dedup_key = f"{rule_id}:{correlation_key}"
        ordered = sorted(events, key=lambda e: e.source_timestamp_iso)
        ev_ids = [e.event_id for e in ordered]
        modules = sorted({e.source_module for e in ordered})
        centres = sorted({e.centre_id for e in ordered if e.centre_id})
        timeline = [
            {
                "timestamp": e.source_timestamp_iso,
                "module": e.source_module,
                "action": e.action,
                "result": e.result,
                "event_id": e.event_id,
            }
            for e in ordered
        ]
        evidence_refs = [f"audit:{e.event_id}:{e.record_hash[:12]}" for e in ordered]

        with self._lock:
            existing = self._active_incidents.get(dedup_key)
            if existing is not None and existing.status not in (
                IncidentStatus.RESOLVED,
                IncidentStatus.FALSE_POSITIVE,
            ):
                for eid in ev_ids:
                    if eid not in existing.related_event_ids:
                        existing.related_event_ids.append(eid)
                for m in modules:
                    if m not in existing.affected_modules:
                        existing.affected_modules.append(m)
                for c in centres:
                    if c not in existing.affected_centres:
                        existing.affected_centres.append(c)
                existing.timeline = timeline
                existing.evidence_references = evidence_refs
                existing.escalation_count += 1
                if severity == IncidentSeverity.CRITICAL:
                    existing.severity = IncidentSeverity.CRITICAL
                return existing

            inc_id = f"INC-{secrets.token_hex(5).upper()}"
            inc = SecurityIncident(
                incident_id=inc_id,
                severity=severity,
                status=IncidentStatus.OPEN,
                rule_id=rule_id,
                correlation_key=correlation_key,
                related_event_ids=ev_ids,
                affected_modules=modules,
                affected_centres=centres,
                timeline=timeline,
                explanation=explanation,
                recommended_response=recommended_response,
                evidence_references=evidence_refs,
            )
            self._active_incidents[dedup_key] = inc
            self._all_incidents[inc_id] = inc
            return inc

    def correlate(self, event: NormalizedSecurityEvent) -> List[SecurityIncident]:
        triggered: List[SecurityIncident] = []
        with self._lock:
            if event.actor_id:
                self._actor_events[event.actor_id].append(event)
                actor_hist = list(self._actor_events[event.actor_id])
            else:
                actor_hist = [event]

            if event.centre_id:
                self._centre_events[event.centre_id].append(event)
                centre_hist = list(self._centre_events[event.centre_id])
            else:
                centre_hist = []

        actor_actions = {e.action for e in actor_hist}
        # Scenario A: Suspicious Administrator (unusual login + bulk access + paper regeneration)
        if (
            {"unusual_login", "bulk_question_access", "paper_regeneration_attempt"} <= actor_actions
            and event.actor_id
        ):
            matched = [
                e for e in actor_hist
                if e.action in {"unusual_login", "bulk_question_access", "paper_regeneration_attempt"}
            ]
            triggered.append(
                self._upsert_incident(
                    rule_id="CORR_SUSPICIOUS_ADMIN",
                    correlation_key=event.actor_id,
                    severity=IncidentSeverity.CRITICAL,
                    events=matched,
                    explanation=(
                        f"Correlated unusual login, bulk question access, and paper regeneration attempt "
                        f"for actor {event.actor_id} (investigative indicator, not proof of guilt)."
                    ),
                    recommended_response="Require step-up MFA verification and escalate for security admin review.",
                )
            )

        # Scenario B: Insider Leak (unusual setter activity + suspicious access + forensic leak match)
        leak_actions = {"unusual_setter_activity", "suspicious_access", "forensic_leak_match"}
        if leak_actions <= actor_actions or (
            event.action == "forensic_leak_match" and any(e.action in {"unusual_setter_activity", "suspicious_access"} for e in actor_hist)
        ):
            matched = [e for e in actor_hist if e.action in leak_actions]
            triggered.append(
                self._upsert_incident(
                    rule_id="CORR_INSIDER_LEAK",
                    correlation_key=event.actor_id or event.paper_id or "global",
                    severity=IncidentSeverity.CRITICAL,
                    events=matched,
                    explanation="Correlated setter anomaly, suspicious access, and forensic leak match.",
                    recommended_response="Preserve Module 6/8 evidence chain and assign lead forensic investigator.",
                )
            )

        # Scenario C: Offline Centre Attack (device change + invalid auth + replay + clock rollback)
        if centre_hist:
            centre_actions = {e.action for e in centre_hist}
            offline_attack_set = {
                "device_identity_change",
                "invalid_release_authorisation",
                "replay_attempt",
                "clock_rollback",
            }
            if len(centre_actions & offline_attack_set) >= 3:
                matched = [e for e in centre_hist if e.action in offline_attack_set]
                triggered.append(
                    self._upsert_incident(
                        rule_id="CORR_OFFLINE_CENTRE_ATTACK",
                        correlation_key=event.centre_id,
                        severity=IncidentSeverity.CRITICAL,
                        events=matched,
                        explanation=f"Multi-stage offline centre attack indicators on {event.centre_id}.",
                        recommended_response="Verify centre hardware attestation and freeze offline package sync for centre.",
                    )
                )

        # Scenario D: Trustee Abuse (repeated approval failures + duplicate approval + suspicious approval)
        trustee_set = {
            "approval_failure",
            "duplicate_trustee_approval",
            "suspicious_trustee_approval",
        }
        if len(actor_actions & trustee_set) >= 2 and event.actor_id:
            matched = [e for e in actor_hist if e.action in trustee_set]
            sev = IncidentSeverity.CRITICAL if len(matched) >= 3 else IncidentSeverity.HIGH
            triggered.append(
                self._upsert_incident(
                    rule_id="CORR_TRUSTEE_ABUSE",
                    correlation_key=event.actor_id,
                    severity=sev,
                    events=matched,
                    explanation=f"Correlated trustee approval abuse indicators for {event.actor_id}.",
                    recommended_response="Audit trustee key status and require human security committee review.",
                )
            )

        # External Red-Team Attack Arena probe
        if event.action == "external_attack_arena_probe":
            triggered.append(
                self._upsert_incident(
                    rule_id="CORR_EXTERNAL_ATTACK_ARENA",
                    correlation_key=f"arena-step-{event.metadata.get('step', 'X')}",
                    severity=event.severity,
                    events=[event],
                    explanation=str(event.metadata.get("detail") or f"External Attack Arena probe detected on {event.centre_id or 'CTR-001'}."),
                    recommended_response="Review AI Monitor and Security Inspector Malicious Activity feed.",
                )
            )

        # Repeated attack escalation (>= 3 HIGH/CRITICAL failed events)
        high_failures = [
            e for e in actor_hist
            if e.result in ("BLOCK", "DENY", "FAIL") and e.severity in (IncidentSeverity.HIGH, IncidentSeverity.CRITICAL)
        ]
        if len(high_failures) >= 3 and event.actor_id:
            triggered.append(
                self._upsert_incident(
                    rule_id="CORR_REPEATED_ATTACK",
                    correlation_key=event.actor_id,
                    severity=IncidentSeverity.HIGH,
                    events=high_failures,
                    explanation=f"Repeated high-severity security blocks ({len(high_failures)}) for {event.actor_id}.",
                    recommended_response="Investigate source IP/session and confirm Module 1 rate-limit lockout.",
                )
            )

        return triggered

    def list_incidents(self) -> List[SecurityIncident]:
        with self._lock:
            return list(self._all_incidents.values())

    def get_incident(self, incident_id: str) -> Optional[SecurityIncident]:
        with self._lock:
            return self._all_incidents.get(incident_id)
