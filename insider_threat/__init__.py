"""Ghost Paper Module 6: Insider Threat Detection & Behavioural Analysis."""

from .detector import InsiderThreatDetector
from .evidence import AlertAndEvidenceManager, EvidenceRecord
from .models import (
    ActivityEvent,
    AlertStatus,
    RiskAssessment,
    SecurityAlert,
    Severity,
    TriggeredRule,
    UserBaseline,
)

__all__ = [
    "ActivityEvent",
    "AlertAndEvidenceManager",
    "AlertStatus",
    "EvidenceRecord",
    "InsiderThreatDetector",
    "RiskAssessment",
    "SecurityAlert",
    "Severity",
    "TriggeredRule",
    "UserBaseline",
]
