"""Models for Ghost Paper Module 9: GHOST COMMAND Central Monitoring & Incident Response."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class IncidentSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


@dataclass(frozen=True)
class NormalizedSecurityEvent:
    """Common normalized security event format across Modules 1-8."""

    event_id: str
    seq: int
    ingested_at_iso: str
    source_timestamp_iso: str
    timestamp_source: str  # "TRUSTED_INTERNAL" or "CLIENT_UNTRUSTED"
    source_module: str  # M1_NETWORK .. M8_FORENSICS
    category: str
    severity: IncidentSeverity
    actor_id: str
    role: str
    centre_id: str
    device_id: str
    paper_id: str
    action: str
    result: str
    correlation_id: str
    metadata: Dict[str, Any]
    prev_hash: str
    record_hash: str
    signature_b64: str


@dataclass(frozen=True)
class SignedCheckpoint:
    """Ed25519-signed periodic checkpoint detecting chain truncation or deletion."""

    checkpoint_id: str
    created_at_iso: str
    last_seq: int
    last_record_hash: str
    event_count: int
    signature_b64: str


@dataclass(frozen=True)
class AuditVerificationReport:
    """Result of full hash-chain and signed-checkpoint verification."""

    chain_valid: bool
    checkpoints_valid: bool
    total_events: int
    total_checkpoints: int
    broken_at_seq: Optional[int]
    failure_reason: str = ""


@dataclass
class SecurityIncident:
    """Correlated security incident across one or more Ghost Paper modules."""

    incident_id: str
    severity: IncidentSeverity
    status: IncidentStatus
    rule_id: str
    correlation_key: str
    related_event_ids: List[str] = field(default_factory=list)
    affected_modules: List[str] = field(default_factory=list)
    affected_centres: List[str] = field(default_factory=list)
    timeline: List[Dict[str, str]] = field(default_factory=list)
    explanation: str = ""
    recommended_response: str = ""
    assigned_investigator: Optional[str] = None
    evidence_references: List[str] = field(default_factory=list)
    resolution_notes: str = ""
    escalation_count: int = 1
