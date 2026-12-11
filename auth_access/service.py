"""Authentication, session lifecycle, and Module 1 SecurityGateway integration."""

import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

from network_security import SecurityGateway

from .crypto import PasswordHasher, TOTPVerifier, TokenError, TokenService
from .models import Role, SessionRecord, TokenClaims, UserAccount
from .rbac import AccessController
from .store import AuthStateStore


class AuthenticationError(Exception):
    """Raised when credentials, MFA, session, or token validation fails."""


@dataclass(frozen=True)
class AuthTokens:
    """Issued access and refresh tokens plus server session ID."""

    session_id: str
    access_token: str
    refresh_token: str
    role: Role
    mfa_verified: bool


class AuthService:
    """Zero Trust authentication service integrated with Module 1's SecurityGateway."""

    def __init__(
        self,
        gateway: SecurityGateway,
        store: AuthStateStore,
        token_service: TokenService,
        password_hasher: Optional[PasswordHasher] = None,
        access_ttl_seconds: int = 900,
        refresh_ttl_seconds: int = 7200,
    ) -> None:
        self.gateway = gateway
        self.store = store
        self.tokens = token_service
        self.hasher = password_hasher or PasswordHasher()
        self.access_ttl_seconds = access_ttl_seconds
        self.refresh_ttl_seconds = refresh_ttl_seconds
        self.access_controller = AccessController(store)

    def _audit(
        self,
        event_type: str,
        outcome: str,
        client_ip: str,
        actor_id: Optional[str] = None,
        actor_role: Optional[Role] = None,
        reason: str = "",
    ) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "outcome": outcome,
            "actor_id": actor_id,
            "actor_role": actor_role.value if actor_role else None,
            "client_ip": client_ip,
            "reason": reason,
        }
        self.store.record_audit(record)
        self.gateway.logger.log_event(
            event_type=event_type,
            severity="INFO" if outcome == "ALLOW" else "HIGH",
            action=outcome,
            client_ip=client_ip,
            method="AUTH",
            path="/api/v1/auth",
            reason=reason or event_type,
            details={"actor_id": actor_id, "role": actor_role.value if actor_role else None},
        )

    def register_user(
        self,
        user_id: str,
        username: str,
        password: str,
        role: Role,
        mfa_secret: Optional[str] = None,
        centre_id: Optional[str] = None,
    ) -> UserAccount:
        mfa_required = role in (Role.TRUSTEE, Role.ADMIN)
        if mfa_required and not mfa_secret:
            raise ValueError("Trustees and administrators must have an MFA secret configured")
        if role == Role.CENTRE and not centre_id:
            raise ValueError("Centre accounts must be bound to a centre_id")

        account = UserAccount(
            user_id=user_id,
            username=username,
            password_hash=self.hasher.hash_password(password),
            role=role,
            is_active=True,
            mfa_secret=mfa_secret,
            mfa_required=mfa_required,
            centre_id=centre_id,
        )
        self.store.add_user(account)
        return account

    def login(
        self,
        username: str,
        password: str,
        client_ip: str,
        mfa_code: Optional[str] = None,
        now: Optional[float] = None,
    ) -> AuthTokens:
        # Respect Module 1 brute-force lockout state
        lock = self.gateway.rate_limiter.is_locked_out(client_ip, subject="login")
        if not lock.allowed:
            self._audit("auth_login_locked", "BLOCK", client_ip, reason=lock.reason)
            raise AuthenticationError("Account/IP temporarily locked out")

        user = self.store.get_user_by_username(username)
        if user is None or not user.is_active or not self.hasher.verify_password(password, user.password_hash):
            self.gateway.record_auth_outcome(client_ip, success=False, subject="login")
            self._audit("auth_login_failed", "DENY", client_ip, reason="Invalid credentials")
            raise AuthenticationError("Invalid credentials")

        mfa_verified = False
        if user.mfa_required:
            if not mfa_code or not user.mfa_secret or not TOTPVerifier.verify_code(user.mfa_secret, mfa_code, for_time=now):
                self.gateway.record_auth_outcome(client_ip, success=False, subject="login")
                self._audit(
                    "auth_mfa_failed",
                    "DENY",
                    client_ip,
                    actor_id=user.user_id,
                    actor_role=user.role,
                    reason="Missing or invalid MFA code",
                )
                raise AuthenticationError("Valid MFA code required")
            mfa_verified = True

        ts = now if now is not None else time.time()
        session_id = secrets.token_urlsafe(24)
        session = SessionRecord(
            session_id=session_id,
            user_id=user.user_id,
            role=user.role,
            mfa_verified=mfa_verified,
            created_at=ts,
            expires_at=ts + self.access_ttl_seconds,
            refresh_expires_at=ts + self.refresh_ttl_seconds,
            revoked=False,
            centre_id=user.centre_id,
        )
        self.store.save_session(session)

        access_token, _ = self.tokens.issue_token(
            session_id=session_id,
            user_id=user.user_id,
            role=user.role,
            token_type="access",
            mfa_verified=mfa_verified,
            ttl_seconds=self.access_ttl_seconds,
            centre_id=user.centre_id,
            now=ts,
        )
        refresh_token, _ = self.tokens.issue_token(
            session_id=session_id,
            user_id=user.user_id,
            role=user.role,
            token_type="refresh",
            mfa_verified=mfa_verified,
            ttl_seconds=self.refresh_ttl_seconds,
            centre_id=user.centre_id,
            now=ts,
        )

        self.gateway.record_auth_outcome(client_ip, success=True, subject="login")
        self._audit(
            "auth_login_success",
            "ALLOW",
            client_ip,
            actor_id=user.user_id,
            actor_role=user.role,
            reason="Authenticated",
        )
        return AuthTokens(
            session_id=session_id,
            access_token=access_token,
            refresh_token=refresh_token,
            role=user.role,
            mfa_verified=mfa_verified,
        )

    def authenticate_request(
        self, access_token: str, now: Optional[float] = None
    ) -> Tuple[TokenClaims, SessionRecord]:
        try:
            claims = self.tokens.verify_token(access_token, expected_type="access", now=now)
        except TokenError as exc:
            raise AuthenticationError(str(exc)) from exc

        if self.store.is_token_revoked(claims.jti):
            raise AuthenticationError("Token has been revoked")

        session = self.store.get_session(claims.session_id)
        if session is None or session.revoked:
            raise AuthenticationError("Session is missing or revoked")

        ts = now if now is not None else time.time()
        if ts >= session.refresh_expires_at:
            raise AuthenticationError("Session expired")

        return claims, session

    def refresh_session(
        self, refresh_token: str, client_ip: str, now: Optional[float] = None
    ) -> AuthTokens:
        try:
            claims = self.tokens.verify_token(refresh_token, expected_type="refresh", now=now)
        except TokenError as exc:
            raise AuthenticationError(str(exc)) from exc

        if self.store.is_token_revoked(claims.jti):
            raise AuthenticationError("Refresh token already used or revoked")

        session = self.store.get_session(claims.session_id)
        ts = now if now is not None else time.time()
        if session is None or session.revoked or ts >= session.refresh_expires_at:
            raise AuthenticationError("Session expired or revoked")

        # Rotate refresh token by revoking old jti
        self.store.revoke_token_jti(claims.jti, claims.expires_at)
        session.expires_at = ts + self.access_ttl_seconds
        self.store.save_session(session)

        new_access, _ = self.tokens.issue_token(
            session_id=session.session_id,
            user_id=session.user_id,
            role=session.role,
            token_type="access",
            mfa_verified=session.mfa_verified,
            ttl_seconds=self.access_ttl_seconds,
            centre_id=session.centre_id,
            now=ts,
        )
        new_refresh, _ = self.tokens.issue_token(
            session_id=session.session_id,
            user_id=session.user_id,
            role=session.role,
            token_type="refresh",
            mfa_verified=session.mfa_verified,
            ttl_seconds=self.refresh_ttl_seconds,
            centre_id=session.centre_id,
            now=ts,
        )
        self._audit(
            "auth_token_refreshed",
            "ALLOW",
            client_ip,
            actor_id=session.user_id,
            actor_role=session.role,
            reason="Session refreshed",
        )
        return AuthTokens(
            session_id=session.session_id,
            access_token=new_access,
            refresh_token=new_refresh,
            role=session.role,
            mfa_verified=session.mfa_verified,
        )

    def revoke_session(
        self,
        session_id: str,
        client_ip: str,
        access_token: Optional[str] = None,
    ) -> None:
        session = self.store.get_session(session_id)
        self.store.revoke_session(session_id)
        if access_token:
            try:
                claims = self.tokens.verify_token(access_token, expected_type="access")
                self.store.revoke_token_jti(claims.jti, claims.expires_at)
            except TokenError:
                pass
        self._audit(
            "auth_session_revoked",
            "ALLOW",
            client_ip,
            actor_id=session.user_id if session else None,
            actor_role=session.role if session else None,
            reason="Session revoked",
        )
