"""Forensic investigation engine with RBAC, upload validation, custody, and Module 1-7 integration."""

import base64
import hashlib
import json
import os
import secrets
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from auth_access import AccessController, Role, SessionRecord, TokenClaims
from crypto_security import AdvancedKMSProvider
from insider_threat import ActivityEvent, AlertAndEvidenceManager
from network_security import SecurityGateway
from paper_generation import GeneratedPaper

from .matcher import ForensicMatcher
from .models import (
    ForensicReport,
    ForensicStatus,
    LeakEvidenceRecord,
    MatchType,
    QuestionMatch,
)


class ForensicSecurityError(Exception):
    """Raised on invalid upload, evidence tampering, or forensic validation failure."""


ALLOWED_UPLOAD_EXTENSIONS = frozenset({".txt", ".json", ".csv"})
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB


class ForensicInvestigationEngine:
    """Orchestrates leak evidence preservation, multi-layer analysis, and reporting."""

    DOMAIN_EVIDENCE = "ghostpaper.forensic.evidence.v1"

    def __init__(
        self,
        access_controller: AccessController,
        kms: AdvancedKMSProvider,
        gateway: SecurityGateway,
        threat_mgr: Optional[AlertAndEvidenceManager] = None,
        matcher: Optional[ForensicMatcher] = None,
    ) -> None:
        self._access = access_controller
        self._kms = kms
        self._gateway = gateway
        self._threat_mgr = threat_mgr
        self._matcher = matcher or ForensicMatcher()
        self._lock = threading.Lock()
        self._evidence: Dict[str, LeakEvidenceRecord] = {}
        self._reports: Dict[str, ForensicReport] = {}

    def _authorize_investigator(self, claims: TokenClaims, session: Optional[SessionRecord]) -> None:
        if claims.role == Role.AUDITOR:
            self._access.authorize_audit_read(claims, session)
        else:
            self._access.authorize_admin_operation(claims, session)

    def _log_custody(self, event_type: str, actor_id: str, evidence_id: str, reason: str) -> None:
        self._gateway.logger.log_event(
            event_type=event_type,
            severity="INFO",
            action="ALLOW",
            client_ip="internal-forensics",
            method="FORENSICS",
            path=f"/internal/forensics/{evidence_id}",
            reason=reason,
            details={"actor_id": actor_id, "evidence_id": evidence_id},
        )

    def _emit_module6_event(self, actor_id: str, role: str, evidence_id: str, status: ForensicStatus) -> None:
        if self._threat_mgr is None:
            return
        action = "paper_access_denied" if status == ForensicStatus.STRONG_MATCH else "forensic_leak_investigation"
        self._threat_mgr.process_event(
            ActivityEvent(
                event_id=f"for-{evidence_id}",
                timestamp_utc=datetime.now(timezone.utc),
                actor_id=actor_id,
                role=role,
                action=action,
                resource_id=evidence_id,
                success=True,
                details={"forensic_status": status.value},
            )
        )

    @staticmethod
    def _validate_upload(filename: str, raw_bytes: bytes) -> List[str]:
        if not filename or ".." in filename or "/" in filename or "\\" in filename:
            raise ForensicSecurityError("Invalid filename or path traversal detected")
        _, ext = os.path.splitext(filename.lower())
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            raise ForensicSecurityError(f"Unsupported upload file type: {ext}")
        if not raw_bytes or len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise ForensicSecurityError("Upload is empty or exceeds maximum allowed size")
        if b"\x00" in raw_bytes:
            raise ForensicSecurityError("Binary/null-byte content rejected in text leak upload")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ForensicSecurityError("Upload must be valid UTF-8 text") from exc

        if ext == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ForensicSecurityError("Malformed JSON leak upload") from exc
            if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
                raise ForensicSecurityError("JSON leak upload must be a list of question strings")
            return [x.strip() for x in parsed if x.strip()]

        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            raise ForensicSecurityError("No question items found in upload")
        return lines

    def upload_evidence(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        filename: str,
        raw_bytes: bytes,
        source_description: str,
        signing_key_id: str,
    ) -> LeakEvidenceRecord:
        self._authorize_investigator(claims, session)
        self._validate_upload(filename, raw_bytes)

        evidence_id = f"EVD-{secrets.token_hex(6)}"
        sha256_digest = hashlib.sha256(raw_bytes).hexdigest()
        sig = self._kms.sign(
            key_id=signing_key_id,
            actor_id=claims.user_id,
            domain=self.DOMAIN_EVIDENCE,
            message=sha256_digest.encode("ascii"),
        )
        rec = LeakEvidenceRecord(
            evidence_id=evidence_id,
            filename=filename,
            source_description=source_description,
            uploaded_by=claims.user_id,
            uploaded_at_iso=datetime.now(timezone.utc).isoformat(),
            raw_bytes=bytes(raw_bytes),
            sha256_digest=sha256_digest,
            signing_key_id=signing_key_id,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )
        with self._lock:
            self._evidence[evidence_id] = rec

        self._log_custody("forensic_evidence_uploaded", claims.user_id, evidence_id, f"Evidence {filename} preserved")
        return rec

    def verify_evidence_integrity(self, evidence_id: str) -> bool:
        with self._lock:
            rec = self._evidence.get(evidence_id)
        if rec is None:
            return False
        actual_sha = hashlib.sha256(rec.raw_bytes).hexdigest()
        if actual_sha != rec.sha256_digest:
            return False
        sig = base64.b64decode(rec.signature_b64)
        return self._kms.verify(
            key_id=rec.signing_key_id,
            domain=self.DOMAIN_EVIDENCE,
            message=rec.sha256_digest.encode("ascii"),
            signature=sig,
        )

    def investigate_leak(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        evidence_id: str,
        question_bank: Dict[str, str],
        papers: Sequence[GeneratedPaper],
        question_setters: Optional[Dict[str, str]] = None,
    ) -> ForensicReport:
        self._authorize_investigator(claims, session)
        with self._lock:
            rec = self._evidence.get(evidence_id)
        if rec is None:
            raise ForensicSecurityError(f"Evidence not found: {evidence_id}")

        integrity_ok = self.verify_evidence_integrity(evidence_id)
        if not integrity_ok:
            raise ForensicSecurityError("Evidence integrity verification failed; possible tampering")

        leaked_items = self._validate_upload(rec.filename, rec.raw_bytes)
        matches = self._matcher.match_questions(leaked_items, question_bank, question_setters=question_setters)

        exact_matches = tuple(m for m in matches if m.match_type == MatchType.EXACT)
        approx_matches = tuple(
            m for m in matches if m.match_type in (MatchType.EDITED_WORDING, MatchType.SEMANTIC_APPROXIMATE)
        )
        unmatched = tuple(m for m in matches if m.match_type == MatchType.UNMATCHED)
        attributions = self._matcher.attribute_papers(matches, papers, max_candidates=3)

        exact_c = len(exact_matches)
        edited_c = sum(1 for m in matches if m.match_type == MatchType.EDITED_WORDING)
        sem_c = sum(1 for m in matches if m.match_type == MatchType.SEMANTIC_APPROXIMATE)

        if exact_c >= 5 or (exact_c + edited_c) >= 10:
            status = ForensicStatus.STRONG_MATCH
            overall = (
                f"Strong investigative match: {exact_c} exact and {edited_c} wording-edited matches "
                f"across {len(attributions)} candidate paper(s)."
            )
        elif (exact_c + edited_c + sem_c) > 0:
            status = ForensicStatus.INVESTIGATION_REQUIRED
            overall = (
                f"Investigation required: {exact_c} exact, {edited_c} edited, and {sem_c} semantic-approximate "
                f"matches found; requires human verification."
            )
        else:
            status = ForensicStatus.INCONCLUSIVE
            overall = "Inconclusive: no significant matches against the known question bank."

        report = ForensicReport(
            evidence_id=evidence_id,
            evidence_sha256=rec.sha256_digest,
            investigated_at_iso=datetime.now(timezone.utc).isoformat(),
            investigator_id=claims.user_id,
            algorithm_version=self._matcher.ALGORITHM_VERSION,
            total_questions_detected=len(leaked_items),
            exact_matches=exact_matches,
            approximate_matches=approx_matches,
            unmatched_questions=unmatched,
            candidate_source_papers=attributions,
            evidence_integrity_verified=integrity_ok,
            limitations_and_alternatives=(
                "Similarity scores are heuristic investigative indicators, not statistically validated probabilities "
                "or proof of guilt. Semantic-only matches or setter access history may reflect common curriculum "
                "terminology or independent authoring."
            ),
            final_status=status,
            overall_explanation=overall,
        )
        with self._lock:
            self._reports[evidence_id] = report

        self._log_custody(
            "forensic_investigation_completed",
            claims.user_id,
            evidence_id,
            f"Completed analysis ({status.value}, total={len(leaked_items)})",
        )
        self._emit_module6_event(claims.user_id, claims.role.value, evidence_id, status)
        return report

    def get_report(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        evidence_id: str,
    ) -> ForensicReport:
        self._authorize_investigator(claims, session)
        with self._lock:
            rep = self._reports.get(evidence_id)
        if rep is None:
            raise ForensicSecurityError(f"Report not found for {evidence_id}")
        self._log_custody("forensic_report_accessed", claims.user_id, evidence_id, "Forensic report accessed")
        return rep

    def investigate_setter_memory(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        setter_id: str,
        remembered_items: Sequence[str],
        setter_questions: Dict[str, str],
    ) -> Tuple[QuestionMatch, ...]:
        self._authorize_investigator(claims, session)
        setters_map = {qid: setter_id for qid in setter_questions}
        matches = self._matcher.match_questions(remembered_items, setter_questions, question_setters=setters_map)
        self._log_custody(
            "forensic_setter_memory_check",
            claims.user_id,
            setter_id,
            f"Compared {len(remembered_items)} items against setter {setter_id} records (not proof of leak)",
        )
        return tuple(matches)
