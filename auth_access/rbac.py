"""Least-privilege RBAC and object-level access control for Ghost Paper."""

import threading
import time
from datetime import datetime, timezone
from typing import Dict, FrozenSet, Optional

from .models import PaperReleaseState, Permission, Role, SessionRecord, TokenClaims
from .store import AuthStateStore


class AuthorizationError(Exception):
    """Raised when server-side RBAC, MFA, quorum, or object-level authorization fails."""


ROLE_PERMISSIONS: Dict[Role, FrozenSet[Permission]] = {
    Role.SETTER: frozenset({Permission.QUESTION_READ_OWN, Permission.QUESTION_WRITE_OWN}),
    Role.TRUSTEE: frozenset({Permission.PAPER_APPROVE_RELEASE}),
    Role.ADMIN: frozenset({Permission.SYSTEM_MANAGE}),
    Role.CENTRE: frozenset({Permission.CENTRE_FETCH_ASSIGNED_PAPER, Permission.CENTRE_OFFLINE_SYNC}),
    Role.AUDITOR: frozenset({Permission.AUDIT_READ}),
}


class AccessController:
    """Enforces Zero Trust server-side RBAC, object-level bindings, and 3-of-5 release policy."""

    def __init__(self, store: AuthStateStore) -> None:
        self._store = store
        self._lock = threading.Lock()

    def _check_session_and_permission(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        permission: Permission,
        require_mfa: bool = False,
    ) -> None:
        if session is None or session.revoked:
            raise AuthorizationError("Session is missing or revoked")
        if session.user_id != claims.user_id or session.role != claims.role:
            raise AuthorizationError("Token claims do not match server-side session")
        allowed_perms = ROLE_PERMISSIONS.get(claims.role, frozenset())
        if permission not in allowed_perms:
            raise AuthorizationError(f"Role {claims.role.value} lacks permission {permission.value}")
        if require_mfa and not (claims.mfa_verified and session.mfa_verified):
            raise AuthorizationError("Server-verified MFA is required for this operation")

    def authorize_setter_question(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        question_owner_id: str,
        write: bool = False,
    ) -> None:
        perm = Permission.QUESTION_WRITE_OWN if write else Permission.QUESTION_READ_OWN
        self._check_session_and_permission(claims, session, perm, require_mfa=False)
        if claims.user_id != question_owner_id:
            raise AuthorizationError("IDOR blocked: setter cannot access another setter's question")

    def authorize_admin_operation(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        client_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        # Never trust client-supplied X-Admin-MFA-Verified header; rely strictly on server-side MFA state.
        _ = client_headers
        self._check_session_and_permission(claims, session, Permission.SYSTEM_MANAGE, require_mfa=True)

    def authorize_audit_read(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
    ) -> None:
        self._check_session_and_permission(claims, session, Permission.AUDIT_READ, require_mfa=False)

    def record_trustee_approval(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        paper_id: str,
        now: Optional[datetime] = None,
    ) -> PaperReleaseState:
        self._check_session_and_permission(
            claims, session, Permission.PAPER_APPROVE_RELEASE, require_mfa=True
        )
        ts = now or datetime.now(timezone.utc)
        with self._lock:
            state = self._store.get_release_state(paper_id)
            if state is None:
                raise AuthorizationError("Paper release policy not found")
            if claims.user_id in state.approvals:
                raise AuthorizationError("Duplicate trustee approval rejected")
            if len(state.approvals) >= state.total_trustees:
                raise AuthorizationError("Maximum trustee approvals already recorded")
            state.approvals[claims.user_id] = ts
            self._store.set_release_state(state)
            return state

    def authorize_centre_paper_access(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        requested_centre_id: str,
        requested_paper_id: str,
        nonce: str,
        counter: int,
        now: Optional[datetime] = None,
        now_epoch: Optional[float] = None,
    ) -> None:
        self._check_session_and_permission(
            claims, session, Permission.CENTRE_FETCH_ASSIGNED_PAPER, require_mfa=False
        )
        if not claims.centre_id or claims.centre_id != requested_centre_id:
            raise AuthorizationError("IDOR blocked: centre credential bound to a different centre_id")

        current_epoch = now_epoch if now_epoch is not None else time.time()
        with self._lock:
            binding = self._store.get_centre_binding(claims.centre_id)
            if binding is None:
                raise AuthorizationError("Centre credential binding not found")
            if current_epoch >= binding.expires_at:
                raise AuthorizationError("Centre credential binding expired")
            if binding.assigned_paper_id != requested_paper_id:
                raise AuthorizationError("Centre is not assigned to the requested paper")
            if not nonce or nonce in binding.seen_nonces:
                raise AuthorizationError("Replayed or missing centre request nonce")
            if counter <= binding.last_nonce_counter:
                raise AuthorizationError("Stale or replayed centre counter")

            release_state = self._store.get_release_state(requested_paper_id)
            if release_state is None or not release_state.is_released(now=now):
                raise AuthorizationError("Paper release policy not satisfied (requires 3-of-5 quorum and time >= T)")

            binding.seen_nonces.add(nonce)
            binding.last_nonce_counter = counter
            self._store.set_centre_binding(binding)
