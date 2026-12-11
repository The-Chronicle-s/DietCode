"""Session, token revocation, user, centre-binding, and audit storage."""

import json
import threading
import time
from typing import Any, Dict, List, Optional, Set

from .models import (
    CentreCredentialBinding,
    PaperReleaseState,
    SessionRecord,
    UserAccount,
)


class AuthStateStore:
    """Thread-safe state store with optional Redis-backed distributed session & revocation."""

    def __init__(self, redis_url: str = "") -> None:
        self._lock = threading.Lock()
        self._users_by_name: Dict[str, UserAccount] = {}
        self._users_by_id: Dict[str, UserAccount] = {}
        self._sessions: Dict[str, SessionRecord] = {}
        self._revoked_jtis: Dict[str, float] = {}
        self._centre_bindings: Dict[str, CentreCredentialBinding] = {}
        self._release_states: Dict[str, PaperReleaseState] = {}
        self._audit_records: List[Dict[str, Any]] = []
        self._redis = None

        if redis_url:
            try:
                import redis  # type: ignore

                self._redis = redis.from_url(redis_url)
            except Exception:
                self._redis = None

    def add_user(self, user: UserAccount) -> None:
        with self._lock:
            self._users_by_name[user.username] = user
            self._users_by_id[user.user_id] = user

    def get_user_by_username(self, username: str) -> Optional[UserAccount]:
        with self._lock:
            return self._users_by_name.get(username)

    def get_user_by_id(self, user_id: str) -> Optional[UserAccount]:
        with self._lock:
            return self._users_by_id.get(user_id)

    def save_session(self, session: SessionRecord) -> None:
        with self._lock:
            self._sessions[session.session_id] = session
        if self._redis is not None:
            try:
                ttl = max(1, int(session.refresh_expires_at - time.time()))
                payload = json.dumps(
                    {
                        "session_id": session.session_id,
                        "user_id": session.user_id,
                        "role": session.role.value,
                        "mfa_verified": session.mfa_verified,
                        "created_at": session.created_at,
                        "expires_at": session.expires_at,
                        "refresh_expires_at": session.refresh_expires_at,
                        "revoked": session.revoked,
                        "centre_id": session.centre_id,
                    }
                )
                self._redis.setex(f"gp:sess:{session.session_id}", ttl, payload)
            except Exception:
                pass

    def get_session(self, session_id: str) -> Optional[SessionRecord]:
        with self._lock:
            return self._sessions.get(session_id)

    def revoke_session(self, session_id: str) -> None:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is not None:
                sess.revoked = True
        if self._redis is not None:
            try:
                self._redis.delete(f"gp:sess:{session_id}")
            except Exception:
                pass

    def revoke_token_jti(self, jti: str, expires_at: float) -> None:
        with self._lock:
            self._revoked_jtis[jti] = expires_at
        if self._redis is not None:
            try:
                ttl = max(1, int(expires_at - time.time()))
                self._redis.setex(f"gp:revoked:{jti}", ttl, "1")
            except Exception:
                pass

    def is_token_revoked(self, jti: str) -> bool:
        if self._redis is not None:
            try:
                if self._redis.exists(f"gp:revoked:{jti}"):
                    return True
            except Exception:
                pass
        with self._lock:
            return jti in self._revoked_jtis

    def set_centre_binding(self, binding: CentreCredentialBinding) -> None:
        with self._lock:
            self._centre_bindings[binding.centre_id] = binding

    def get_centre_binding(self, centre_id: str) -> Optional[CentreCredentialBinding]:
        with self._lock:
            return self._centre_bindings.get(centre_id)

    def set_release_state(self, state: PaperReleaseState) -> None:
        with self._lock:
            self._release_states[state.paper_id] = state

    def get_release_state(self, paper_id: str) -> Optional[PaperReleaseState]:
        with self._lock:
            return self._release_states.get(paper_id)

    def record_audit(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self._audit_records.append(entry)

    def list_audits(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._audit_records)
