"""Network and internet security configuration for Ghost Paper."""

from dataclasses import dataclass, field
from typing import FrozenSet, Tuple


@dataclass(frozen=True)
class RateLimitRule:
    """Sliding-window rate limit rule."""

    max_requests: int
    window_seconds: int


@dataclass(frozen=True)
class SecurityConfig:
    """Central configuration for network, gateway, rate-limit, and IDS controls."""

    # General API rate limits
    default_rate_limit: RateLimitRule = RateLimitRule(max_requests=60, window_seconds=60)
    auth_rate_limit: RateLimitRule = RateLimitRule(max_requests=10, window_seconds=60)
    release_rate_limit: RateLimitRule = RateLimitRule(max_requests=30, window_seconds=60)

    # Brute-force protection (login / trustee approval endpoints)
    brute_force_max_failures: int = 5
    brute_force_window_seconds: int = 300
    brute_force_lockout_seconds: int = 900

    # Request size and HTTP hygiene
    max_body_bytes: int = 1_048_576  # 1 MiB
    max_url_length: int = 2048
    allowed_methods: FrozenSet[str] = frozenset(
        {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
    )

    # Internal-only / restricted prefixes that must never be exposed publicly
    blocked_internal_prefixes: Tuple[str, ...] = (
        "/internal",
        "/kms",
        "/keys",
        "/db",
        "/postgres",
        "/redis",
        "/metrics",
        "/.env",
        "/.git",
    )

    # Admin prefixes requiring explicit strong auth + trusted network/gateway headers
    admin_prefixes: Tuple[str, ...] = (
        "/admin",
        "/api/v1/admin",
        "/api/v1/trustees/internal",
    )

    # Protected API prefixes requiring an Authorization bearer token or gateway-verified cert
    protected_api_prefixes: Tuple[str, ...] = (
        "/api/v1/questions",
        "/api/v1/papers",
        "/api/v1/centres",
        "/api/v1/trustees",
        "/api/v1/forensics",
        "/api/v1/admin",
    )

    # Offline examination centre sync endpoints (must remain reachable for authorised centres)
    offline_centre_prefixes: Tuple[str, ...] = (
        "/api/v1/centres/offline-sync",
        "/api/v1/centres/package",
    )

    # Sensitive fields that must NEVER appear in security logs or error responses
    redacted_keys: FrozenSet[str] = frozenset(
        {
            "password",
            "token",
            "authorization",
            "secret",
            "key",
            "encryption_key",
            "private_key",
            "question_text",
            "questions",
            "paper_content",
            "answer",
            "options",
        }
    )

    # Optional Redis URL for distributed rate limiting (e.g. redis://redis:6379/0)
    redis_url: str = ""

    # Security event log file path (empty string = stdout/logger only)
    audit_log_path: str = ""
