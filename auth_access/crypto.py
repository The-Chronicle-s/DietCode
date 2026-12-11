"""Cryptographic primitives: password hashing, TOTP MFA, and signed tokens."""

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Any, Dict, Optional

from .models import Role, TokenClaims

try:
    from argon2 import PasswordHasher as _Argon2Hasher  # type: ignore
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch  # type: ignore

    _HAS_ARGON2 = True
except ImportError:
    _Argon2Hasher = None
    _Argon2Mismatch = Exception
    _HAS_ARGON2 = False


class PasswordHasher:
    """Password hashing using Argon2id when available, or memory-hard scrypt fallback."""

    def __init__(self) -> None:
        self._argon2 = _Argon2Hasher() if _HAS_ARGON2 else None

    @property
    def algorithm(self) -> str:
        return "argon2id" if self._argon2 is not None else "scrypt"

    def hash_password(self, password: str) -> str:
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters")
        if self._argon2 is not None:
            return self._argon2.hash(password)
        salt = secrets.token_bytes(16)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=32,
        )
        return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"

    def verify_password(self, password: str, stored_hash: str) -> bool:
        if not password or not stored_hash:
            return False
        if stored_hash.startswith("$argon2"):
            if self._argon2 is None:
                return False
            try:
                return bool(self._argon2.verify(stored_hash, password))
            except _Argon2Mismatch:
                return False
        if stored_hash.startswith("scrypt$"):
            try:
                _, n_s, r_s, p_s, salt_b64, hash_b64 = stored_hash.split("$")
                salt = base64.b64decode(salt_b64)
                expected = base64.b64decode(hash_b64)
                derived = hashlib.scrypt(
                    password.encode("utf-8"),
                    salt=salt,
                    n=int(n_s),
                    r=int(r_s),
                    p=int(p_s),
                    dklen=len(expected),
                )
                return hmac.compare_digest(derived, expected)
            except Exception:
                return False
        return False


class TOTPVerifier:
    """RFC 6238 TOTP MFA generator and constant-time verifier."""

    @staticmethod
    def generate_secret() -> str:
        return base64.b32encode(secrets.token_bytes(20)).decode("ascii")

    @staticmethod
    def generate_code(secret: str, for_time: Optional[float] = None, step: int = 30, digits: int = 6) -> str:
        ts = int(for_time if for_time is not None else time.time())
        counter = ts // step
        key = base64.b32decode(secret.upper(), casefold=True)
        msg = struct.pack(">Q", counter)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
        return str(code_int).zfill(digits)

    @classmethod
    def verify_code(
        cls,
        secret: str,
        code: str,
        for_time: Optional[float] = None,
        step: int = 30,
        window: int = 1,
    ) -> bool:
        if not secret or not code or not code.isdigit():
            return False
        ts = int(for_time if for_time is not None else time.time())
        for delta in range(-window, window + 1):
            expected = cls.generate_code(secret, for_time=ts + (delta * step), step=step)
            if hmac.compare_digest(code, expected):
                return True
        return False


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class TokenError(Exception):
    """Raised when a token is forged, malformed, expired, or has invalid type."""


class TokenService:
    """HMAC-SHA256 signed JWT-format token issuer and verifier."""

    def __init__(self, signing_key: str) -> None:
        if not signing_key or len(signing_key) < 32:
            raise ValueError("Token signing key must be at least 32 characters")
        self._key = signing_key.encode("utf-8")

    def issue_token(
        self,
        session_id: str,
        user_id: str,
        role: Role,
        token_type: str,
        mfa_verified: bool,
        ttl_seconds: int,
        centre_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> tuple[str, TokenClaims]:
        ts = now if now is not None else time.time()
        jti = secrets.token_urlsafe(16)
        exp = ts + ttl_seconds
        header = {"alg": "HS256", "typ": "JWT"}
        payload: Dict[str, Any] = {
            "jti": jti,
            "sid": session_id,
            "sub": user_id,
            "role": role.value,
            "typ": token_type,
            "mfa": mfa_verified,
            "iat": ts,
            "exp": exp,
        }
        if centre_id is not None:
            payload["cid"] = centre_id

        signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64u_encode(json.dumps(payload, separators=(',', ':')).encode())}"
        sig = hmac.new(self._key, signing_input.encode("ascii"), hashlib.sha256).digest()
        token = f"{signing_input}.{_b64u_encode(sig)}"
        claims = TokenClaims(
            jti=jti,
            session_id=session_id,
            user_id=user_id,
            role=role,
            token_type=token_type,
            mfa_verified=mfa_verified,
            issued_at=ts,
            expires_at=exp,
            centre_id=centre_id,
        )
        return token, claims

    def verify_token(
        self,
        token: str,
        expected_type: str = "access",
        now: Optional[float] = None,
    ) -> TokenClaims:
        if not token or token.count(".") != 2:
            raise TokenError("Malformed token")
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}"
        expected_sig = hmac.new(self._key, signing_input.encode("ascii"), hashlib.sha256).digest()
        try:
            actual_sig = _b64u_decode(sig_b64)
        except Exception as exc:
            raise TokenError("Invalid token signature encoding") from exc
        if not hmac.compare_digest(actual_sig, expected_sig):
            raise TokenError("Forged or invalid token signature")

        try:
            header = json.loads(_b64u_decode(header_b64))
            payload = json.loads(_b64u_decode(payload_b64))
        except Exception as exc:
            raise TokenError("Invalid token payload") from exc

        if header.get("alg") != "HS256":
            raise TokenError("Unsupported token algorithm")
        if payload.get("typ") != expected_type:
            raise TokenError("Invalid token type")

        ts = now if now is not None else time.time()
        exp = float(payload.get("exp", 0))
        if ts >= exp:
            raise TokenError("Token expired")

        try:
            role = Role(payload["role"])
        except Exception as exc:
            raise TokenError("Invalid role claim") from exc

        return TokenClaims(
            jti=str(payload["jti"]),
            session_id=str(payload["sid"]),
            user_id=str(payload["sub"]),
            role=role,
            token_type=str(payload["typ"]),
            mfa_verified=bool(payload.get("mfa", False)),
            issued_at=float(payload["iat"]),
            expires_at=exp,
            centre_id=payload.get("cid"),
        )
