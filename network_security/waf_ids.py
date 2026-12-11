"""Application-layer WAF and Intrusion Detection (IDS) request inspector."""

import re
from dataclasses import dataclass
from typing import Mapping, Tuple
from urllib.parse import unquote

from .config import SecurityConfig


@dataclass(frozen=True)
class InspectionResult:
    """Outcome of WAF/IDS inspection on an incoming HTTP request."""

    allowed: bool
    status_code: int = 200
    event_type: str = "allow"
    severity: str = "INFO"
    reason: str = ""


_SQLI_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(\bunion\b\s+\bselect\b|\bselect\b.+\bfrom\b|\binsert\b\s+\binto\b)", re.IGNORECASE),
    re.compile(r"(\bdrop\b\s+\btable\b|\bdelete\b\s+\bfrom\b|\bupdate\b\s+\w+\s+\bset\b)", re.IGNORECASE),
    re.compile(r"(['\"])\s*(or|and)\s+\d+\s*=\s*\d+", re.IGNORECASE),
    re.compile(r"(--|#|/\*.*\*/|;\s*(drop|select|exec|xp_cmdshell))", re.IGNORECASE),
    re.compile(r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", re.IGNORECASE),
)

_XSS_TRAVERSAL_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)", re.IGNORECASE),
    re.compile(r"<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=", re.IGNORECASE),
    re.compile(r"\x00"),
)

_INTERNAL_SSRF_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|"
        r"10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)",
        re.IGNORECASE,
    ),
    re.compile(r"(postgres|redis|kms|vault|key-service)\s*:\s*\d+", re.IGNORECASE),
)

_SUSPICIOUS_UA_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|hydra|zgrab)", re.IGNORECASE),
)


class WAFIDSInspector:
    """Inspects HTTP requests for WAF violations, IDS anomalies, and internal-service probing."""

    def __init__(self, config: SecurityConfig) -> None:
        self._config = config

    def inspect(
        self,
        method: str,
        path: str,
        query_string: str,
        headers: Mapping[str, str],
        body: bytes = b"",
    ) -> InspectionResult:
        """Run layered HTTP hygiene, internal-route isolation, WAF, and auth-header checks."""
        norm_headers = {k.lower(): v for k, v in headers.items()}
        norm_method = method.upper()
        decoded_path = unquote(path)
        decoded_query = unquote(query_string)
        lower_path = decoded_path.lower()

        # 1. HTTP method and protocol hygiene
        if norm_method not in self._config.allowed_methods:
            return InspectionResult(
                allowed=False,
                status_code=405,
                event_type="suspicious_http_method",
                severity="MEDIUM",
                reason=f"Disallowed HTTP method: {norm_method}",
            )

        if "host" not in norm_headers or not norm_headers["host"].strip():
            return InspectionResult(
                allowed=False,
                status_code=400,
                event_type="suspicious_http_header",
                severity="MEDIUM",
                reason="Missing Host header",
            )

        if "transfer-encoding" in norm_headers and "content-length" in norm_headers:
            return InspectionResult(
                allowed=False,
                status_code=400,
                event_type="http_request_smuggling",
                severity="HIGH",
                reason="Conflicting Transfer-Encoding and Content-Length headers",
            )

        if len(path) + len(query_string) > self._config.max_url_length:
            return InspectionResult(
                allowed=False,
                status_code=414,
                event_type="oversized_url",
                severity="MEDIUM",
                reason="Request URI exceeds maximum allowed length",
            )

        if len(body) > self._config.max_body_bytes:
            return InspectionResult(
                allowed=False,
                status_code=413,
                event_type="oversized_payload",
                severity="MEDIUM",
                reason="Request payload exceeds maximum allowed size",
            )

        # 2. Scanner / attack-tool User-Agent detection
        user_agent = norm_headers.get("user-agent", "")
        for pattern in _SUSPICIOUS_UA_PATTERNS:
            if pattern.search(user_agent):
                return InspectionResult(
                    allowed=False,
                    status_code=403,
                    event_type="ids_suspicious_user_agent",
                    severity="HIGH",
                    reason="Automated vulnerability scanner User-Agent blocked",
                )

        # 3. Block attempts to reach internal services, KMS, DB, or dotfiles from public endpoints
        for prefix in self._config.blocked_internal_prefixes:
            if lower_path == prefix or lower_path.startswith(prefix + "/"):
                return InspectionResult(
                    allowed=False,
                    status_code=403,
                    event_type="internal_service_probe",
                    severity="CRITICAL",
                    reason=f"Blocked attempt to access internal/restricted path: {prefix}",
                )

        # 4. Path traversal, XSS, null-byte, and SSRF inspection
        body_text = body.decode("utf-8", errors="ignore")
        combined_surface = f"{decoded_path} {decoded_query} {body_text}"

        for pattern in _XSS_TRAVERSAL_PATTERNS:
            if pattern.search(combined_surface):
                return InspectionResult(
                    allowed=False,
                    status_code=403,
                    event_type="waf_traversal_or_xss",
                    severity="HIGH",
                    reason="Path traversal, null-byte, or XSS payload detected",
                )

        for pattern in _INTERNAL_SSRF_PATTERNS:
            if pattern.search(combined_surface):
                return InspectionResult(
                    allowed=False,
                    status_code=403,
                    event_type="waf_ssrf_internal_target",
                    severity="CRITICAL",
                    reason="SSRF attempt targeting internal network or service port detected",
                )

        # 5. SQL Injection inspection
        for pattern in _SQLI_PATTERNS:
            if pattern.search(combined_surface):
                return InspectionResult(
                    allowed=False,
                    status_code=403,
                    event_type="waf_sql_injection",
                    severity="HIGH",
                    reason="SQL injection signature detected",
                )

        # 6. Gateway-level enforcement for admin & protected API routes (delegates actual auth to Auth module)
        if any(lower_path.startswith(p) for p in self._config.admin_prefixes):
            auth_header = norm_headers.get("authorization", "")
            mfa_header = norm_headers.get("x-admin-mfa-verified", "").lower()
            if not auth_header.startswith("Bearer ") or mfa_header != "true":
                return InspectionResult(
                    allowed=False,
                    status_code=401,
                    event_type="unauthorised_admin_access",
                    severity="HIGH",
                    reason="Admin interface requires strong Bearer authentication and MFA verification",
                )

        if any(lower_path.startswith(p) for p in self._config.protected_api_prefixes):
            auth_header = norm_headers.get("authorization", "")
            if not auth_header.startswith("Bearer ") or len(auth_header) < 16:
                return InspectionResult(
                    allowed=False,
                    status_code=401,
                    event_type="unauthorised_api_request",
                    severity="MEDIUM",
                    reason="Protected API endpoint requires valid Bearer authorization header",
                )

        return InspectionResult(allowed=True)
