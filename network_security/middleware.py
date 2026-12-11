"""FastAPI/ASGI-compatible network security gateway middleware."""

import json
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Tuple

from .config import RateLimitRule, SecurityConfig
from .rate_limiter import InMemoryRateLimiter, create_rate_limiter
from .security_logger import SecurityEventLogger
from .waf_ids import WAFIDSInspector


SECURITY_RESPONSE_HEADERS: Dict[str, str] = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


@dataclass(frozen=True)
class GatewayDecision:
    """Decision returned by SecurityGateway for an incoming request."""

    allowed: bool
    status_code: int
    headers: Dict[str, str]
    error_body: Optional[Dict[str, str]] = None
    event_type: str = "allow"


class SecurityGateway:
    """Framework-agnostic security gateway enforcing rate limits, brute-force lockouts, WAF/IDS, and logging."""

    def __init__(
        self,
        config: Optional[SecurityConfig] = None,
        rate_limiter: Optional[InMemoryRateLimiter] = None,
        logger: Optional[SecurityEventLogger] = None,
        trust_proxy_headers: bool = False,
    ) -> None:
        self.config = config or SecurityConfig()
        self.rate_limiter = rate_limiter or create_rate_limiter(self.config)
        self.logger = logger or SecurityEventLogger(
            log_file=self.config.audit_log_path,
            redacted_keys=self.config.redacted_keys,
        )
        self.inspector = WAFIDSInspector(self.config)
        self.trust_proxy_headers = trust_proxy_headers

    def resolve_client_ip(self, peer_ip: str, headers: Mapping[str, str]) -> str:
        """Resolve client IP, trusting X-Forwarded-For only behind a verified reverse proxy."""
        if self.trust_proxy_headers:
            xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For")
            if xff:
                return xff.split(",")[0].strip()
            xri = headers.get("x-real-ip") or headers.get("X-Real-IP")
            if xri:
                return xri.strip()
        return peer_ip

    def _select_rate_bucket(self, path: str, method: str = "GET") -> Tuple[str, RateLimitRule]:
        lower = path.lower()
        if lower.startswith("/api/v1/auth") or lower.startswith("/login"):
            return "auth", self.config.auth_rate_limit
        if lower.startswith("/api/v1/papers/release") or (
            lower.startswith("/api/v1/trustees") and method.upper() != "GET"
        ):
            return "release", self.config.release_rate_limit
        return "default", self.config.default_rate_limit

    def evaluate_request(
        self,
        peer_ip: str,
        method: str,
        path: str,
        query_string: str,
        headers: Mapping[str, str],
        body: bytes = b"",
    ) -> GatewayDecision:
        """Evaluate an incoming HTTP request through all network security controls."""
        client_ip = self.resolve_client_ip(peer_ip, headers)
        lower_path = path.lower()
        response_headers = dict(SECURITY_RESPONSE_HEADERS)

        # 1. Brute-force lockout check on authentication / trustee approval endpoints
        is_auth_route = lower_path.startswith("/api/v1/auth") or lower_path.startswith("/login")
        if is_auth_route:
            lock_decision = self.rate_limiter.is_locked_out(client_ip, subject="login")
            if not lock_decision.allowed:
                response_headers["Retry-After"] = str(lock_decision.retry_after_seconds)
                self.logger.log_event(
                    event_type="brute_force_lockout",
                    severity="HIGH",
                    action="BLOCK",
                    client_ip=client_ip,
                    method=method,
                    path=path,
                    reason=lock_decision.reason,
                )
                return GatewayDecision(
                    allowed=False,
                    status_code=429,
                    headers=response_headers,
                    error_body={"error": "Too many failed attempts. Temporarily locked out."},
                    event_type="brute_force_lockout",
                )

        # 2. Sliding-window rate limit check
        bucket_name, rule = self._select_rate_bucket(path, method)
        rl_decision = self.rate_limiter.check_rate_limit(client_ip, bucket_name, rule)
        response_headers["X-RateLimit-Remaining"] = str(rl_decision.remaining)
        if not rl_decision.allowed:
            response_headers["Retry-After"] = str(rl_decision.retry_after_seconds)
            self.logger.log_event(
                event_type="rate_limit_exceeded",
                severity="MEDIUM",
                action="BLOCK",
                client_ip=client_ip,
                method=method,
                path=path,
                reason=rl_decision.reason,
                details={"bucket": bucket_name},
            )
            return GatewayDecision(
                allowed=False,
                status_code=429,
                headers=response_headers,
                error_body={"error": "Rate limit exceeded. Please retry later."},
                event_type="rate_limit_exceeded",
            )

        # 3. WAF & IDS inspection
        waf_result = self.inspector.inspect(
            method=method,
            path=path,
            query_string=query_string,
            headers=headers,
            body=body,
        )
        if not waf_result.allowed:
            self.logger.log_event(
                event_type=waf_result.event_type,
                severity=waf_result.severity,
                action="BLOCK",
                client_ip=client_ip,
                method=method,
                path=path,
                reason=waf_result.reason,
            )
            return GatewayDecision(
                allowed=False,
                status_code=waf_result.status_code,
                headers=response_headers,
                error_body={"error": "Request blocked by Ghost Paper security gateway."},
                event_type=waf_result.event_type,
            )

        return GatewayDecision(
            allowed=True,
            status_code=200,
            headers=response_headers,
            event_type="allow",
        )

    def record_auth_outcome(self, client_ip: str, success: bool, subject: str = "login") -> None:
        """Hook for the Auth module to report login/approval outcomes for brute-force tracking."""
        if success:
            self.rate_limiter.clear_auth_failures(client_ip, subject=subject)
            return
        decision = self.rate_limiter.record_auth_failure(client_ip, subject=subject)
        self.logger.log_event(
            event_type="auth_failure_recorded" if decision.allowed else "brute_force_triggered",
            severity="MEDIUM" if decision.allowed else "HIGH",
            action="MONITOR" if decision.allowed else "LOCKOUT",
            client_ip=client_ip,
            method="POST",
            path="/api/v1/auth/login",
            reason=decision.reason or "Authentication failure recorded",
            details={"remaining_attempts": decision.remaining},
        )


class GhostPaperSecurityMiddleware:
    """ASGI 3.0 middleware compatible with FastAPI / Starlette."""

    def __init__(
        self,
        app: Callable[[Dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]],
        gateway: Optional[SecurityGateway] = None,
        config: Optional[SecurityConfig] = None,
        trust_proxy_headers: bool = False,
    ) -> None:
        self.app = app
        self.gateway = gateway or SecurityGateway(config=config, trust_proxy_headers=trust_proxy_headers)

    async def __call__(
        self,
        scope: Dict[str, Any],
        receive: Callable[[], Awaitable[Dict[str, Any]]],
        send: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        peer_ip = client[0] if client else "unknown"
        method = scope.get("method", "GET")
        path = scope.get("path", "/")
        query_string = scope.get("query_string", b"").decode("utf-8", errors="ignore")
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }

        # Buffer request body up to max_body_bytes + 1 for inspection and replay
        max_bytes = self.gateway.config.max_body_bytes
        chunks: list[bytes] = []
        total_len = 0
        more_body = True
        while more_body:
            message = await receive()
            chunk = message.get("body", b"")
            total_len += len(chunk)
            chunks.append(chunk)
            more_body = message.get("more_body", False)
            if total_len > max_bytes:
                break

        body = b"".join(chunks)
        decision = self.gateway.evaluate_request(
            peer_ip=peer_ip,
            method=method,
            path=path,
            query_string=query_string,
            headers=headers,
            body=body,
        )

        if not decision.allowed:
            payload = json.dumps(decision.error_body or {"error": "Forbidden"}).encode("utf-8")
            raw_headers = [
                (k.lower().encode("latin-1"), v.encode("latin-1"))
                for k, v in decision.headers.items()
            ]
            raw_headers.append((b"content-type", b"application/json"))
            raw_headers.append((b"content-length", str(len(payload)).encode("latin-1")))
            await send({"type": "http.response.start", "status": decision.status_code, "headers": raw_headers})
            await send({"type": "http.response.body", "body": payload})
            return

        # Replay buffered body to downstream FastAPI app
        body_sent = False

        async def replay_receive() -> Dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def inject_headers_send(message: Dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                existing = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in existing}
                for k, v in decision.headers.items():
                    if k.lower().encode("latin-1") not in existing_names:
                        existing.append((k.lower().encode("latin-1"), v.encode("latin-1")))
                message["headers"] = existing
            await send(message)

        await self.app(scope, replay_receive, inject_headers_send)
