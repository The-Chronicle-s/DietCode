"""Sliding-window rate limiter and brute-force lockout protection."""

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Tuple

from .config import RateLimitRule, SecurityConfig


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of a rate-limit or brute-force check."""

    allowed: bool
    remaining: int
    retry_after_seconds: int
    reason: str = ""


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter and brute-force tracker.

    In multi-worker production deployments, configure RedisRateLimiter with
    a shared Redis instance on the internal app_net segment.
    """

    def __init__(self, config: SecurityConfig) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._requests: Dict[str, Deque[float]] = defaultdict(deque)
        self._failures: Dict[str, Deque[float]] = defaultdict(deque)
        self._lockouts: Dict[str, float] = {}

    def _prune(self, bucket: Deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def check_rate_limit(
        self, client_ip: str, bucket_name: str, rule: RateLimitRule, now: Optional[float] = None
    ) -> RateLimitDecision:
        """Check and record a request against a sliding-window rate limit."""
        ts = now if now is not None else time.monotonic()
        key = f"{bucket_name}:{client_ip}"
        cutoff = ts - rule.window_seconds

        with self._lock:
            q = self._requests[key]
            self._prune(q, cutoff)
            if len(q) >= rule.max_requests:
                retry_after = max(1, int(q[0] + rule.window_seconds - ts) + 1)
                return RateLimitDecision(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=retry_after,
                    reason=f"Rate limit exceeded for {bucket_name} ({rule.max_requests}/{rule.window_seconds}s)",
                )
            q.append(ts)
            remaining = max(0, rule.max_requests - len(q))
            return RateLimitDecision(allowed=True, remaining=remaining, retry_after_seconds=0)

    def is_locked_out(
        self, client_ip: str, subject: str = "login", now: Optional[float] = None
    ) -> RateLimitDecision:
        """Check whether an IP/subject pair is currently locked out due to brute-force failures."""
        ts = now if now is not None else time.monotonic()
        key = f"bf:{client_ip}:{subject}"
        with self._lock:
            unlock_at = self._lockouts.get(key)
            if unlock_at is not None:
                if ts < unlock_at:
                    retry_after = max(1, int(unlock_at - ts) + 1)
                    return RateLimitDecision(
                        allowed=False,
                        remaining=0,
                        retry_after_seconds=retry_after,
                        reason="Temporary lockout due to repeated authentication failures",
                    )
                del self._lockouts[key]
        return RateLimitDecision(
            allowed=True,
            remaining=self._config.brute_force_max_failures,
            retry_after_seconds=0,
        )

    def record_auth_failure(
        self, client_ip: str, subject: str = "login", now: Optional[float] = None
    ) -> RateLimitDecision:
        """Record an authentication failure and trigger lockout if threshold is reached."""
        ts = now if now is not None else time.monotonic()
        key = f"bf:{client_ip}:{subject}"
        cutoff = ts - self._config.brute_force_window_seconds

        with self._lock:
            q = self._failures[key]
            self._prune(q, cutoff)
            q.append(ts)
            if len(q) >= self._config.brute_force_max_failures:
                self._lockouts[key] = ts + self._config.brute_force_lockout_seconds
                q.clear()
                return RateLimitDecision(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=self._config.brute_force_lockout_seconds,
                    reason="Brute-force threshold reached; client temporarily locked out",
                )
            remaining = self._config.brute_force_max_failures - len(q)
            return RateLimitDecision(allowed=True, remaining=remaining, retry_after_seconds=0)

    def clear_auth_failures(self, client_ip: str, subject: str = "login") -> None:
        """Clear failure history after a successful authentication."""
        key = f"bf:{client_ip}:{subject}"
        with self._lock:
            self._failures.pop(key, None)
            self._lockouts.pop(key, None)


def create_rate_limiter(config: SecurityConfig) -> InMemoryRateLimiter:
    """Factory returning an in-memory rate limiter (or Redis-backed when configured & available)."""
    if config.redis_url:
        try:
            import redis  # type: ignore

            return RedisRateLimiter(config, redis.from_url(config.redis_url))
        except Exception:
            # Fall back to local in-memory limiter if redis package/server is unavailable
            pass
    return InMemoryRateLimiter(config)


class RedisRateLimiter(InMemoryRateLimiter):
    """Redis-backed sliding-window rate limiter for multi-instance FastAPI deployments."""

    def __init__(self, config: SecurityConfig, redis_client: object) -> None:
        super().__init__(config)
        self._redis = redis_client

    def check_rate_limit(
        self, client_ip: str, bucket_name: str, rule: RateLimitRule, now: Optional[float] = None
    ) -> RateLimitDecision:
        ts = now if now is not None else time.time()
        key = f"gp:rl:{bucket_name}:{client_ip}"
        cutoff = ts - rule.window_seconds
        try:
            pipe = self._redis.pipeline()  # type: ignore[attr-defined]
            pipe.zremrangebyscore(key, 0, cutoff)
            pipe.zcard(key)
            pipe.zadd(key, {f"{ts}:{time.monotonic_ns()}": ts})
            pipe.expire(key, rule.window_seconds)
            _, count, _, _ = pipe.execute()
            if count >= rule.max_requests:
                return RateLimitDecision(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=rule.window_seconds,
                    reason=f"Rate limit exceeded for {bucket_name}",
                )
            return RateLimitDecision(
                allowed=True,
                remaining=max(0, rule.max_requests - count - 1),
                retry_after_seconds=0,
            )
        except Exception:
            return super().check_rate_limit(client_ip, bucket_name, rule, now=now)
