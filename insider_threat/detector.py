"""Layered insider-threat detector: deterministic rules + behavioural baselines + z-score anomalies."""

import threading
from collections import defaultdict, deque
from datetime import timedelta
from typing import Deque, Dict, List, Optional

from .models import (
    ActivityEvent,
    RiskAssessment,
    Severity,
    TriggeredRule,
    UserBaseline,
)


class InsiderThreatDetector:
    """Evaluates normalized telemetry events and produces explainable risk assessments."""

    def __init__(
        self,
        window_minutes: int = 30,
        bulk_read_threshold: int = 15,
    ) -> None:
        self._lock = threading.Lock()
        self._window = timedelta(minutes=window_minutes)
        self._bulk_read_threshold = bulk_read_threshold
        self._baselines: Dict[str, UserBaseline] = {}
        self._actor_history: Dict[str, Deque[ActivityEvent]] = defaultdict(deque)
        self._resource_actors: Dict[str, Deque[tuple[ActivityEvent, str]]] = defaultdict(deque)

    def register_baseline(self, baseline: UserBaseline) -> None:
        with self._lock:
            self._baselines[baseline.actor_id] = baseline

    def _prune(self, dq: Deque[ActivityEvent], cutoff) -> None:
        while dq and dq[0].timestamp_utc < cutoff:
            dq.popleft()

    @staticmethod
    def _severity_and_response(score: int) -> tuple[Severity, str]:
        if score >= 80:
            return (
                Severity.CRITICAL,
                "ESCALATE_HUMAN_REVIEW: Notify security admin, preserve evidence, require step-up MFA (never auto-ban or interrupt scheduled exam).",
            )
        if score >= 55:
            return (
                Severity.HIGH,
                "NOTIFY_SECURITY_ADMIN: Require additional authentication and temporarily restrict non-exam bulk operations.",
            )
        if score >= 25:
            return (
                Severity.MEDIUM,
                "MONITOR_AND_LOG: Flag for security analyst review.",
            )
        return (Severity.LOW, "BASELINE_MONITOR: No immediate action required.")

    def evaluate(self, event: ActivityEvent) -> RiskAssessment:
        cutoff = event.timestamp_utc - self._window
        triggered: List[TriggeredRule] = []

        with self._lock:
            history = self._actor_history[event.actor_id]
            self._prune(history, cutoff)
            history.append(event)
            recent = list(history)
            baseline = self._baselines.get(event.actor_id)

            if event.resource_id:
                res_dq = self._resource_actors[event.resource_id]
                while res_dq and res_dq[0][0].timestamp_utc < cutoff:
                    res_dq.popleft()
                res_dq.append((event, event.actor_id))
                distinct_actors = {a for _, a in res_dq}
            else:
                distinct_actors = set()

        # Normal offline-centre sync for assigned centre is expected exam-day traffic
        if event.action == "offline_centre_sync" and event.success:
            if baseline and baseline.assigned_centre_id and event.centre_id == baseline.assigned_centre_id:
                return RiskAssessment(
                    actor_id=event.actor_id,
                    device_id=event.device_id,
                    event_type=event.action,
                    score=0,
                    severity=Severity.LOW,
                    triggered_rules=(),
                    recommended_response="BASELINE_MONITOR: Normal offline-centre synchronisation.",
                )

        # 1 & 2. Bulk / unusual question retrieval + statistical z-score against baseline
        read_count = sum(1 for e in recent if e.action in ("question_read", "question_read_denied"))
        if event.action == "question_read" and read_count >= self._bulk_read_threshold:
            triggered.append(
                TriggeredRule(
                    "R01_BULK_QUESTION_ACCESS",
                    45,
                    f"Actor performed {read_count} question reads in window (threshold {self._bulk_read_threshold})",
                )
            )
        elif baseline and event.action == "question_read" and baseline.std_window_reads > 0:
            z = (read_count - baseline.avg_window_reads) / baseline.std_window_reads
            if z >= 3.0:
                triggered.append(
                    TriggeredRule(
                        "R01_STATISTICAL_READ_SPIKE",
                        30,
                        f"Question read volume ({read_count}) is {z:.1f} std devs above actor baseline ({baseline.avg_window_reads})",
                    )
                )

        # 3. Access outside assigned topics
        if (
            baseline
            and baseline.assigned_topics
            and event.topic
            and event.topic not in baseline.assigned_topics
        ):
            triggered.append(
                TriggeredRule(
                    "R02_OUT_OF_TOPIC_ACCESS",
                    35,
                    f"Accessed topic '{event.topic}' outside assigned topics {sorted(baseline.assigned_topics)}",
                )
            )

        # 3b. Cross-setter restricted question access
        if event.action in ("cross_setter_attempt", "question_read_denied"):
            triggered.append(
                TriggeredRule(
                    "R03_CROSS_SETTER_ACCESS",
                    60,
                    f"Attempted access to another setter's restricted question ({event.resource_id})",
                )
            )

        # 4. Unusual activity outside normal working hours
        if baseline is not None and event.action != "offline_centre_sync":
            start_h, end_h = baseline.normal_hours_utc
            hour = event.timestamp_utc.hour
            if hour < start_h or hour >= end_h:
                triggered.append(
                    TriggeredRule(
                        "R04_OFF_HOURS_ACTIVITY",
                        25,
                        f"Activity at {hour:02d}:00 UTC outside baseline hours {start_h:02d}:00-{end_h:02d}:00 UTC",
                    )
                )

        # 5. Repeated failed access attempts
        fail_count = sum(1 for e in recent if not e.success)
        if fail_count >= 3:
            triggered.append(
                TriggeredRule(
                    "R05_REPEATED_FAILURES",
                    30,
                    f"{fail_count} failed access attempts in recent window",
                )
            )

        # 6. Suspicious paper-package access or admin policy bypass attempt
        if event.action in ("paper_access_denied", "tampered_package", "admin_policy_bypass_attempt"):
            triggered.append(
                TriggeredRule(
                    "R06_SUSPICIOUS_PAPER_OR_ADMIN_ACTION",
                    65,
                    f"Suspicious privileged/paper operation: {event.action}",
                )
            )

        # 7. Unusual trustee approval behaviour
        if event.action in ("duplicate_trustee_approval", "revoked_trustee_key", "unusual_trustee_approval"):
            triggered.append(
                TriggeredRule(
                    "R07_UNUSUAL_TRUSTEE_BEHAVIOUR",
                    60,
                    f"Anomalous trustee approval event: {event.action}",
                )
            )

        # 8. Multiple accounts accessing the same restricted resource
        if len(distinct_actors) >= 3 and event.resource_id:
            triggered.append(
                TriggeredRule(
                    "R08_MULTI_ACCOUNT_SHARED_RESOURCE",
                    40,
                    f"{len(distinct_actors)} distinct accounts accessed restricted resource {event.resource_id}",
                )
            )

        # 9. Unusual database export attempts
        if event.action in ("db_bulk_export_blocked", "bulk_export_attempt"):
            triggered.append(
                TriggeredRule(
                    "R09_DB_BULK_EXPORT",
                    80,
                    "Unauthorised database bulk export attempt detected",
                )
            )

        # 10. Repeated attempts to access another centre's data
        cross_centre_count = sum(
            1 for e in recent if e.action in ("cross_centre_attempt", "centre_mismatch")
        )
        if cross_centre_count >= 2 or event.action == "cross_centre_attempt":
            weight = 65 if cross_centre_count >= 2 else 45
            triggered.append(
                TriggeredRule(
                    "R10_CROSS_CENTRE_PROBING",
                    weight,
                    f"Cross-centre access probing ({cross_centre_count} attempt(s) in window)",
                )
            )

        # 11. Suspicious device registration or replacement
        if event.action in ("suspicious_device_replacement", "unauthorised_device", "revoked_device_used"):
            triggered.append(
                TriggeredRule(
                    "R11_SUSPICIOUS_DEVICE_CHANGE",
                    60,
                    f"Suspicious device lifecycle event: {event.action} ({event.device_id})",
                )
            )

        # 12. Attempts to alter or delete audit records / backups
        if event.action in ("audit_tamper_attempt", "db_backup_delete_denied", "audit_delete_attempt"):
            triggered.append(
                TriggeredRule(
                    "R12_AUDIT_TAMPER_ATTEMPT",
                    90,
                    f"Attempt to alter or delete audit/backup evidence: {event.action}",
                )
            )

        score = min(100, sum(r.weight for r in triggered))
        severity, response = self._severity_and_response(score)
        return RiskAssessment(
            actor_id=event.actor_id,
            device_id=event.device_id,
            event_type=event.action,
            score=score,
            severity=severity,
            triggered_rules=tuple(triggered),
            recommended_response=response,
        )
