"""Models for Ghost Paper Module 6: Insider Threat Detection & Behavioural Analysis."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, FrozenSet, List, Optional, Tuple


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertStatus(str, Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED_FALSE_POSITIVE = "RESOLVED_FALSE_POSITIVE"
    ESCALATED = "ESCALATED"


@dataclass(frozen=True)
class ActivityEvent:
    """Normalized, question-plaintext-free telemetry event from Modules 1-5."""

    event_id: str
    timestamp_utc: datetime
    actor_id: str
    role: str
    action: str
    resource_id: str = ""
    topic: str = ""
    centre_id: str = ""
    device_id: str = ""
    success: bool = True
    details: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class UserBaseline:
    """Behavioural baseline for an authorised user or centre."""

    actor_id: str
    assigned_topics: FrozenSet[str] = frozenset()
    assigned_centre_id: Optional[str] = None
    normal_hours_utc: Tuple[int, int] = (8, 20)
    avg_window_reads: float = 4.0
    std_window_reads: float = 2.0


@dataclass(frozen=True)
class TriggeredRule:
    """Explainable contribution of a single detection rule or statistical anomaly."""

    rule_id: str
    weight: int
    explanation: str


@dataclass(frozen=True)
class RiskAssessment:
    """Explainable risk score; investigative indicator only, never proof of guilt."""

    actor_id: str
    device_id: str
    event_type: str
    score: int
    severity: Severity
    triggered_rules: Tuple[TriggeredRule, ...]
    recommended_response: str
    investigative_note: str = "Investigative risk indicator only; requires human review and is not proof of misconduct."


@dataclass
class SecurityAlert:
    """Recorded security alert with review and false-positive resolution lifecycle."""

    alert_id: str
    created_at_iso: str
    event_id: str
    assessment: RiskAssessment
    status: AlertStatus = AlertStatus.OPEN
    reviewed_by: Optional[str] = None
    resolution_notes: Optional[str] = None
