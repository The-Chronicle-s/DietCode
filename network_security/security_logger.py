"""Structured security event logger with strict secret and exam-content redaction."""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional


_REDACT_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(password|secret|token|api_key|encryption_key)\s*[=:]\s*\S+", re.IGNORECASE),
)


class SecurityEventLogger:
    """Emits structured JSON security events without exposing questions, keys, or credentials."""

    def __init__(
        self,
        logger_name: str = "ghostpaper.security",
        log_file: str = "",
        redacted_keys: Iterable[str] = (),
    ) -> None:
        self._logger = logging.getLogger(logger_name)
        if not self._logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)
            if log_file:
                file_handler = logging.FileHandler(log_file, encoding="utf-8")
                file_handler.setFormatter(logging.Formatter("%(message)s"))
                self._logger.addHandler(file_handler)
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        self._redacted_keys = {k.lower() for k in redacted_keys}
        self.events: list[Dict[str, Any]] = []

    def _sanitize_value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: ("[REDACTED]" if str(k).lower() in self._redacted_keys else self._sanitize_value(v))
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._sanitize_value(item) for item in value]
        if isinstance(value, str):
            sanitized = value[:512]
            for pattern in _REDACT_PATTERNS:
                sanitized = pattern.sub(r"\1[REDACTED]", sanitized)
            return sanitized
        return value

    def log_event(
        self,
        event_type: str,
        severity: str,
        action: str,
        client_ip: str,
        method: str,
        path: str,
        reason: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Record a sanitized security event."""
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "severity": severity,
            "action": action,
            "client_ip": client_ip,
            "method": method,
            "path": path.split("?")[0][:256],
            "reason": self._sanitize_value(reason),
            "details": self._sanitize_value(details or {}),
        }
        self.events.append(record)
        self._logger.info(json.dumps(record, sort_keys=True))
        return record
