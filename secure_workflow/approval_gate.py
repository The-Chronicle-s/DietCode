"""Stage 2: 3-of-5 Trustee Approval Gate for Decrypted Centre Paper Export."""

import base64
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from auth_access import AccessController, AuthorizationError, Permission, SessionRecord, TokenClaims
from crypto_security import AdvancedKMSProvider, CryptoSecurityError
from network_security import SecurityGateway

from .generator import BalancedCentrePaper, OptionPermutator
from .split_vault import SplitQuestionVault


@dataclass(frozen=True)
class BoundTrusteeApproval:
    """Ed25519-signed approval bound to (centre_id, paper_id, merkle_root)."""

    trustee_id: str
    centre_id: str
    paper_id: str
    merkle_root: str
    key_id: str
    approved_at_iso: str
    signature_b64: str


class PaperApprovalGate:
    """Enforces 3-of-5 distinct MFA-verified trustee approvals before paper decryption."""

    DOMAIN_EXPORT_APPROVAL = "ghostpaper.export.approval.v1"

    def __init__(
        self,
        access_controller: AccessController,
        kms: AdvancedKMSProvider,
        gateway: SecurityGateway,
    ) -> None:
        self._access = access_controller
        self._kms = kms
        self._gateway = gateway
        self._lock = threading.Lock()
        self._approvals: Dict[Tuple[str, str, str], Dict[str, BoundTrusteeApproval]] = {}
        self._seen_nonces: Set[str] = set()

    def submit_approval(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        centre_id: str,
        paper_id: str,
        merkle_root: str,
        trustee_key_id: str,
        request_nonce: str,
    ) -> BoundTrusteeApproval:
        self._access._check_session_and_permission(  # noqa: SLF001
            claims, session, Permission.PAPER_APPROVE_RELEASE, require_mfa=True
        )
        key = (centre_id, paper_id, merkle_root)
        ts_iso = datetime.now(timezone.utc).isoformat()
        payload = f"{centre_id}|{paper_id}|{merkle_root}|{claims.user_id}|{ts_iso}".encode("utf-8")
        sig = self._kms.sign(
            key_id=trustee_key_id,
            actor_id=claims.user_id,
            domain=self.DOMAIN_EXPORT_APPROVAL,
            message=payload,
        )
        if not self._kms.verify(trustee_key_id, self.DOMAIN_EXPORT_APPROVAL, payload, sig):
            raise CryptoSecurityError("Trustee approval signature verification failed")

        rec = BoundTrusteeApproval(
            trustee_id=claims.user_id,
            centre_id=centre_id,
            paper_id=paper_id,
            merkle_root=merkle_root,
            key_id=trustee_key_id,
            approved_at_iso=ts_iso,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )
        with self._lock:
            if not request_nonce or request_nonce in self._seen_nonces:
                raise AuthorizationError("Replayed or missing approval request nonce")
            bucket = self._approvals.setdefault(key, {})
            if claims.user_id in bucket:
                raise AuthorizationError("Duplicate trustee approval rejected")
            self._seen_nonces.add(request_nonce)
            bucket[claims.user_id] = rec

        self._gateway.logger.log_event(
            event_type="export_trustee_approved",
            severity="INFO",
            action="ALLOW",
            client_ip="internal-gate",
            method="APPROVE",
            path=f"/internal/export/{centre_id}/{paper_id}",
            reason=f"Trustee {claims.user_id} approved export",
            details={"centre_id": centre_id, "paper_id": paper_id},
        )
        return rec

    def get_approval_count(self, centre_id: str, paper_id: str, merkle_root: str) -> int:
        with self._lock:
            return len(self._approvals.get((centre_id, paper_id, merkle_root), {}))

    def decrypt_approved_paper(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        paper: BalancedCentrePaper,
        merkle_root: str,
        vault: SplitQuestionVault,
        perms_for_centre: Dict[str, Tuple[str, ...]],
    ) -> Dict[str, Any]:
        # Only MFA-verified admin or centre-bound credential after 3-of-5 quorum
        self._access.authorize_admin_operation(claims, session)
        key = (paper.centre_id, paper.paper_id, merkle_root)
        with self._lock:
            records = list(self._approvals.get(key, {}).values())

        if len(records) < 3:
            raise AuthorizationError(
                f"3-of-5 trustee quorum required before decrypting {paper.paper_id} (have {len(records)})"
            )

        # Re-verify every trustee signature (rejects revoked trustee keys)
        for rec in records:
            payload = f"{rec.centre_id}|{rec.paper_id}|{rec.merkle_root}|{rec.trustee_id}|{rec.approved_at_iso}".encode("utf-8")
            sig = base64.b64decode(rec.signature_b64)
            if not self._kms.verify(rec.key_id, self.DOMAIN_EXPORT_APPROVAL, payload, sig):
                raise CryptoSecurityError(f"Invalid or revoked trustee approval signature for {rec.trustee_id}")

        questions_out: List[Dict[str, Any]] = []
        for idx, qid in enumerate(paper.question_ids, start=1):
            raw_q = vault.decrypt_question_authorized(qid)
            perm = perms_for_centre[qid]
            permuted_q = OptionPermutator.apply_permutation_to_question(raw_q, perm)
            questions_out.append({"number": idx, "question_id": qid, **permuted_q})

        self._gateway.logger.log_event(
            event_type="approved_paper_decrypted",
            severity="INFO",
            action="ALLOW",
            client_ip="internal-gate",
            method="DECRYPT",
            path=f"/internal/export/{paper.centre_id}/{paper.paper_id}",
            reason="Decrypted approved centre paper after 3-of-5 quorum",
            details={"actor_id": claims.user_id, "centre_id": paper.centre_id, "paper_id": paper.paper_id},
        )
        return {
            "centre_id": paper.centre_id,
            "paper_id": paper.paper_id,
            "merkle_root": merkle_root,
            "total_marks": paper.total_marks,
            "average_difficulty": paper.average_difficulty,
            "questions": questions_out,
        }
