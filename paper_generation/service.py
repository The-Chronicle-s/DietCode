"""Paper generation orchestration, encrypted-content binding, signing, and audit chain."""

import base64
import hashlib
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Set, Tuple

from auth_access import AccessController, SessionRecord, TokenClaims
from crypto_security import AdvancedKMSProvider
from insider_threat import ActivityEvent, AlertAndEvidenceManager
from network_security import SecurityGateway

from .models import GeneratedPaper, PaperGenerationError, QuestionMetadata
from .selector import FairnessReport, PaperSelectionEngine


@dataclass(frozen=True)
class GenerationAuditRecord:
    """Tamper-evident hash-chained and Ed25519-signed paper generation audit entry."""

    seq: int
    timestamp_iso: str
    event_type: str
    paper_id: str
    paper_type: str
    fingerprint_sha256: str
    algorithm_version: str
    prev_hash: str
    record_hash: str
    signature_b64: str


class PaperGenerationService:
    """Coordinates metadata-only paper generation across Modules 1-6."""

    DOMAIN_GEN = "ghostpaper.paper.generation.v1"

    def __init__(
        self,
        selector: PaperSelectionEngine,
        access_controller: AccessController,
        kms: AdvancedKMSProvider,
        gateway: SecurityGateway,
        threat_mgr: Optional[AlertAndEvidenceManager] = None,
    ) -> None:
        self._selector = selector
        self._access = access_controller
        self._kms = kms
        self._gateway = gateway
        self._threat_mgr = threat_mgr
        self._lock = threading.Lock()
        self._papers: Dict[str, GeneratedPaper] = {}
        self._audit_chain: List[GenerationAuditRecord] = []
        self._last_hash = "0" * 64

    def _emit_threat(self, actor_id: str, role: str, action: str, resource_id: str, success: bool) -> None:
        if self._threat_mgr is None:
            return
        self._threat_mgr.process_event(
            ActivityEvent(
                event_id=f"gen-{len(self._audit_chain) + 1}-{action}",
                timestamp_utc=datetime.now(timezone.utc),
                actor_id=actor_id,
                role=role,
                action=action,
                resource_id=resource_id,
                success=success,
            )
        )

    def _append_audit(
        self,
        event_type: str,
        paper: GeneratedPaper,
        signing_key_id: str,
        signer_actor_id: str,
    ) -> GenerationAuditRecord:
        ts_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            seq = len(self._audit_chain) + 1
            prev_hash = self._last_hash
            payload = (
                f"{seq}|{ts_iso}|{event_type}|{paper.paper_id}|{paper.paper_type}|"
                f"{paper.fingerprint_sha256}|{paper.algorithm_version}|{prev_hash}"
            ).encode("utf-8")
            rec_hash = hashlib.sha256(payload).hexdigest()
            sig = self._kms.sign(
                key_id=signing_key_id,
                actor_id=signer_actor_id,
                domain=self.DOMAIN_GEN,
                message=rec_hash.encode("ascii"),
            )
            rec = GenerationAuditRecord(
                seq=seq,
                timestamp_iso=ts_iso,
                event_type=event_type,
                paper_id=paper.paper_id,
                paper_type=paper.paper_type,
                fingerprint_sha256=paper.fingerprint_sha256,
                algorithm_version=paper.algorithm_version,
                prev_hash=prev_hash,
                record_hash=rec_hash,
                signature_b64=base64.b64encode(sig).decode("ascii"),
            )
            self._audit_chain.append(rec)
            self._last_hash = rec_hash
            return rec

    def generate_and_bind(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        pool: Sequence[QuestionMetadata],
        centre_ids: Sequence[str],
        available_encrypted_question_ids: Set[str],
        signing_key_id: str,
        paper_type: str = "PAPER_A",
        version: str = "v1",
    ) -> Tuple[List[GeneratedPaper], FairnessReport]:
        # 1. Enforce MFA-verified admin authorization via Module 2
        self._access.authorize_admin_operation(claims, session)

        # 2. Prevent regeneration or replacement of already-approved papers
        with self._lock:
            for cid in centre_ids:
                pid = f"{paper_type}-{cid}-{version}"
                existing = self._papers.get(pid)
                if existing is not None and existing.approved:
                    self._emit_threat(
                        claims.user_id, claims.role.value, "admin_policy_bypass_attempt", pid, success=False
                    )
                    raise PaperGenerationError(f"Approved paper {pid} cannot be regenerated or replaced")

        # 3. Run metadata-only CSPRNG selection (no plaintext questions)
        papers, report = self._selector.generate_for_centres(
            pool=pool,
            centre_ids=centre_ids,
            paper_type=paper_type,
            version=version,
        )

        # 4. Verify every selected question ID binds to an encrypted record in Module 3
        for paper in papers:
            missing = [qid for qid in paper.question_ids if qid not in available_encrypted_question_ids]
            if missing:
                raise PaperGenerationError(
                    f"Missing encrypted question content for {paper.paper_id}: {missing[:3]}"
                )

        # 5. Store, sign audit chain, and log sanitized event via Module 1
        with self._lock:
            for paper in papers:
                self._papers[paper.paper_id] = paper

        for paper in papers:
            self._append_audit("PAPER_GENERATED", paper, signing_key_id, claims.user_id)

        self._gateway.logger.log_event(
            event_type="papers_generated",
            severity="INFO",
            action="ALLOW",
            client_ip="internal-gen",
            method="GEN",
            path="/internal/generate",
            reason=f"Generated {len(papers)} {paper_type} papers (fairness_verified={report.calibration_verified})",
            details={"paper_type": paper_type, "count": len(papers), "gap": report.expected_score_gap},
        )
        return papers, report

    def approve_paper(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        paper_id: str,
        signing_key_id: str,
    ) -> GeneratedPaper:
        self._access.authorize_admin_operation(claims, session)
        with self._lock:
            paper = self._papers.get(paper_id)
            if paper is None:
                raise PaperGenerationError(f"Unknown paper: {paper_id}")
            approved_paper = replace(paper, approved=True)
            self._papers[paper_id] = approved_paper

        self._append_audit("PAPER_APPROVED_LOCKED", approved_paper, signing_key_id, claims.user_id)
        return approved_paper

    def verify_audit_chain(self, signing_key_id: str) -> bool:
        with self._lock:
            records = list(self._audit_chain)

        expected_prev = "0" * 64
        for rec in records:
            if rec.prev_hash != expected_prev:
                return False
            payload = (
                f"{rec.seq}|{rec.timestamp_iso}|{rec.event_type}|{rec.paper_id}|"
                f"{rec.paper_type}|{rec.fingerprint_sha256}|{rec.algorithm_version}|{rec.prev_hash}"
            ).encode("utf-8")
            expected_hash = hashlib.sha256(payload).hexdigest()
            if rec.record_hash != expected_hash:
                return False
            sig = base64.b64decode(rec.signature_b64)
            if not self._kms.verify(
                key_id=signing_key_id,
                domain=self.DOMAIN_GEN,
                message=rec.record_hash.encode("ascii"),
                signature=sig,
            ):
                return False
            expected_prev = rec.record_hash
        return True

    def get_audit_chain(self) -> List[GenerationAuditRecord]:
        with self._lock:
            return list(self._audit_chain)
