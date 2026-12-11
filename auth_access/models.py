"""Domain models for Ghost Paper Module 2: Authentication & Access Control."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, FrozenSet, Optional, Set


class Role(str, Enum):
    """Least-privilege system roles."""

    SETTER = "setter"
    TRUSTEE = "trustee"
    ADMIN = "admin"
    CENTRE = "centre"
    AUDITOR = "auditor"


class Permission(str, Enum):
    """Granular permissions enforced server-side."""

    QUESTION_READ_OWN = "question:read_own"
    QUESTION_WRITE_OWN = "question:write_own"
    PAPER_APPROVE_RELEASE = "paper:approve_release"
    SYSTEM_MANAGE = "system:manage"
    CENTRE_FETCH_ASSIGNED_PAPER = "centre:fetch_assigned_paper"
    CENTRE_OFFLINE_SYNC = "centre:offline_sync"
    AUDIT_READ = "audit:read"


@dataclass
class UserAccount:
    """Server-side user identity record (never trust client-supplied role or IDs)."""

    user_id: str
    username: str
    password_hash: str
    role: Role
    is_active: bool = True
    mfa_secret: Optional[str] = None
    mfa_required: bool = False
    centre_id: Optional[str] = None


@dataclass
class SessionRecord:
    """Server-side session state supporting refresh, expiry, and revocation."""

    session_id: str
    user_id: str
    role: Role
    mfa_verified: bool
    created_at: float
    expires_at: float
    refresh_expires_at: float
    revoked: bool = False
    centre_id: Optional[str] = None


@dataclass(frozen=True)
class TokenClaims:
    """Verified server-side token claims."""

    jti: str
    session_id: str
    user_id: str
    role: Role
    token_type: str  # "access" or "refresh"
    mfa_verified: bool
    issued_at: float
    expires_at: float
    centre_id: Optional[str] = None


@dataclass
class CentreCredentialBinding:
    """Binds a centre account/credential to a specific centre, paper, expiry, and monotonic counter."""

    centre_id: str
    assigned_paper_id: str
    expires_at: float
    last_nonce_counter: int = 0
    seen_nonces: Set[str] = field(default_factory=set)


@dataclass
class PaperReleaseState:
    """Tracks 3-of-5 distinct trustee approvals and scheduled release time T."""

    paper_id: str
    release_time_utc: datetime
    required_approvals: int = 3
    total_trustees: int = 5
    approvals: Dict[str, datetime] = field(default_factory=dict)

    def is_quorum_met(self) -> bool:
        return len(self.approvals) >= self.required_approvals

    def is_released(self, now: Optional[datetime] = None) -> bool:
        current = now or datetime.now(timezone.utc)
        return self.is_quorum_met() and current >= self.release_time_utc
