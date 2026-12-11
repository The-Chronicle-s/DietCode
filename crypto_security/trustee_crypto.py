"""Cryptographic trustee approval signatures and release authorization integrated with Module 2."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional

from auth_access import AccessController, AuthorizationError, Role, SessionRecord, TokenClaims

from .kms import AdvancedKMSProvider
from .primitives import CryptoSecurityError


@dataclass(frozen=True)
class SignedTrusteeApproval:
    """Auditable, signed trustee approval record."""

    paper_id: str
    trustee_id: str
    key_id: str
    key_version: str
    approved_at_iso: str
    signature_b64: str


@dataclass(frozen=True)
class SignedReleaseAuthorization:
    """Cryptographically signed paper-release authorization issued only when quorum + time T are met."""

    paper_id: str
    approved_trustees: tuple[str, ...]
    release_key_id: str
    issued_at_iso: str
    signature_b64: str


class TrusteeCryptoService:
    """Adds Ed25519 signature verification on top of Module 2's 3-of-5 trustee quorum."""

    DOMAIN_APPROVAL = "ghostpaper.trustee.approval.v1"
    DOMAIN_RELEASE = "ghostpaper.paper.release.v1"

    def __init__(self, kms: AdvancedKMSProvider, access_controller: AccessController) -> None:
        self._kms = kms
        self._access = access_controller
        self._signed_approvals: Dict[str, List[SignedTrusteeApproval]] = {}

    @staticmethod
    def _approval_payload(paper_id: str, trustee_id: str, key_version: str, approved_at_iso: str) -> bytes:
        return f"{paper_id}|{trustee_id}|{key_version}|{approved_at_iso}".encode("utf-8")

    def sign_and_record_approval(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        paper_id: str,
        key_id: str,
        now: Optional[datetime] = None,
    ) -> SignedTrusteeApproval:
        ts = now or datetime.now(timezone.utc)
        ts_iso = ts.isoformat()
        key_ver = self._kms.get_signing_key_version(key_id)
        payload = self._approval_payload(paper_id, claims.user_id, key_ver, ts_iso)

        # Sign using trustee's key in KMS (rejects revoked keys or mismatched key owner)
        sig = self._kms.sign(key_id=key_id, actor_id=claims.user_id, domain=self.DOMAIN_APPROVAL, message=payload)
        if not self._kms.verify(key_id=key_id, domain=self.DOMAIN_APPROVAL, message=payload, signature=sig):
            raise CryptoSecurityError("Trustee approval signature self-verification failed")

        # Delegate quorum, MFA, role, and duplicate-approval enforcement to Module 2
        self._access.record_trustee_approval(claims, session, paper_id, now=ts)

        record = SignedTrusteeApproval(
            paper_id=paper_id,
            trustee_id=claims.user_id,
            key_id=key_id,
            key_version=key_ver,
            approved_at_iso=ts_iso,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )
        self._signed_approvals.setdefault(paper_id, []).append(record)
        return record

    def verify_approval_record(self, record: SignedTrusteeApproval) -> bool:
        payload = self._approval_payload(
            record.paper_id, record.trustee_id, record.key_version, record.approved_at_iso
        )
        try:
            sig = base64.b64decode(record.signature_b64)
        except Exception:
            return False
        return self._kms.verify(
            key_id=record.key_id,
            domain=self.DOMAIN_APPROVAL,
            message=payload,
            signature=sig,
        )

    def authorize_and_sign_release(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        paper_id: str,
        release_key_id: str,
        now: Optional[datetime] = None,
    ) -> SignedReleaseAuthorization:
        # Admins and non-trustees cannot bypass quorum; only authorised admin/release pipeline after quorum + T
        if claims.role == Role.ADMIN:
            self._access.authorize_admin_operation(claims, session)
        else:
            raise AuthorizationError("Only MFA-verified admin release pipeline may request release authorization")

        state = self._access._store.get_release_state(paper_id)  # noqa: SLF001
        if state is None or not state.is_released(now=now):
            raise AuthorizationError("Cannot release paper: 3-of-5 quorum or scheduled time T not satisfied")

        records = self._signed_approvals.get(paper_id, [])
        valid_trustees: List[str] = []
        for rec in records:
            if not self.verify_approval_record(rec):
                raise CryptoSecurityError(f"Invalid or revoked trustee signature for {rec.trustee_id}")
            if rec.trustee_id not in valid_trustees:
                valid_trustees.append(rec.trustee_id)

        if len(valid_trustees) < state.required_approvals:
            raise AuthorizationError("Insufficient valid signed trustee approvals")

        ts_iso = (now or datetime.now(timezone.utc)).isoformat()
        rel_payload = f"{paper_id}|{','.join(sorted(valid_trustees))}|{ts_iso}".encode("utf-8")
        sig = self._kms.sign(
            key_id=release_key_id,
            actor_id=claims.user_id,
            domain=self.DOMAIN_RELEASE,
            message=rel_payload,
        )
        return SignedReleaseAuthorization(
            paper_id=paper_id,
            approved_trustees=tuple(sorted(valid_trustees)),
            release_key_id=release_key_id,
            issued_at_iso=ts_iso,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )
