"""RESEARCH SIMULATION ONLY: 3-of-5 Shamir Secret Sharing over GF(256).

WARNING: Reconstructs the paper key in application memory. Do NOT describe or
deploy this as production threshold decryption or threshold MPC/HSM signing.
"""

import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass
from typing import Dict, List, Sequence, Set, Tuple

from auth_access import AccessController, AuthorizationError, Permission, SessionRecord, TokenClaims
from crypto_security import CryptoSecurityError


# GF(256) arithmetic with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def _gf_pow(a: int, power: int) -> int:
    res = 1
    base = a
    while power > 0:
        if power & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        power >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256)")
    return _gf_pow(a, 254)


def _shamir_split_3_of_5(secret_bytes: bytes) -> List[Tuple[int, bytes]]:
    shares = [bytearray(len(secret_bytes)) for _ in range(5)]
    for i, s_byte in enumerate(secret_bytes):
        a1 = secrets.randbelow(256)
        a2 = secrets.randbelow(256)
        for idx in range(5):
            x = idx + 1
            y = s_byte ^ _gf_mul(a1, x) ^ _gf_mul(a2, _gf_mul(x, x))
            shares[idx][i] = y
    return [(idx + 1, bytes(shares[idx])) for idx in range(5)]


def _shamir_reconstruct(shares: Sequence[Tuple[int, bytes]]) -> bytes:
    k = len(shares)
    length = len(shares[0][1])
    out = bytearray(length)
    xs = [s[0] for s in shares]
    for byte_idx in range(length):
        acc = 0
        for i in range(k):
            xi, yi = xs[i], shares[i][1][byte_idx]
            num = 1
            den = 1
            for j in range(k):
                if i == j:
                    continue
                xj = xs[j]
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)
            lagrange = _gf_mul(num, _gf_inv(den))
            acc ^= _gf_mul(yi, lagrange)
        out[byte_idx] = acc
    return bytes(out)


@dataclass(frozen=True)
class ThresholdShare:
    """Simulated Shamir share bound to paper_id, trustee_id, and approval_context."""

    paper_id: str
    trustee_id: str
    approval_context: str
    share_index: int  # 1..5
    share_bytes: bytes
    binding_mac: str


class SimulatedThresholdKeyService:
    """RESEARCH SIMULATION: Splits and reconstructs 32-byte paper keys using 3-of-5 Shamir Secret Sharing."""

    def __init__(self, access_controller: AccessController) -> None:
        self._access = access_controller
        self._lock = threading.Lock()
        self._hmac_key = secrets.token_bytes(32)
        self._revoked_shares: Dict[str, Set[int]] = {}
        self._issued_contexts: Dict[str, str] = {}

    def _compute_mac(
        self, paper_id: str, trustee_id: str, approval_context: str, share_index: int, share_bytes: bytes
    ) -> str:
        msg = f"{paper_id}|{trustee_id}|{approval_context}|{share_index}|".encode("utf-8") + share_bytes
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()

    def split_paper_key(
        self,
        paper_id: str,
        trustee_ids: Sequence[str],
        approval_context: str,
    ) -> Tuple[bytes, List[ThresholdShare]]:
        if len(trustee_ids) != 5 or len(set(trustee_ids)) != 5:
            raise CryptoSecurityError("Threshold split requires exactly 5 distinct trustee IDs")
        paper_key = secrets.token_bytes(32)
        raw_shares = _shamir_split_3_of_5(paper_key)
        bound_shares: List[ThresholdShare] = []
        for (idx, sb), tid in zip(raw_shares, trustee_ids):
            mac = self._compute_mac(paper_id, tid, approval_context, idx, sb)
            bound_shares.append(
                ThresholdShare(
                    paper_id=paper_id,
                    trustee_id=tid,
                    approval_context=approval_context,
                    share_index=idx,
                    share_bytes=sb,
                    binding_mac=mac,
                )
            )
        with self._lock:
            self._issued_contexts[paper_id] = approval_context
        return paper_key, bound_shares

    def revoke_share(self, paper_id: str, share_index: int) -> None:
        with self._lock:
            self._revoked_shares.setdefault(paper_id, set()).add(share_index)

    def reconstruct_paper_key(
        self,
        paper_id: str,
        approval_context: str,
        shares_with_auth: Sequence[Tuple[ThresholdShare, TokenClaims, SessionRecord]],
    ) -> bytes:
        if len(shares_with_auth) < 3:
            raise CryptoSecurityError("Threshold reconstruction requires at least 3 valid distinct shares")

        with self._lock:
            expected_ctx = self._issued_contexts.get(paper_id)
            revoked = set(self._revoked_shares.get(paper_id, set()))

        if expected_ctx is None or expected_ctx != approval_context:
            raise CryptoSecurityError("Approval context mismatch for threshold reconstruction")

        seen_indices: Set[int] = set()
        seen_trustees: Set[str] = set()
        valid_pairs: List[Tuple[int, bytes]] = []

        for share, claims, session in shares_with_auth:
            # Reuse Module 2 session, role, and MFA validation
            try:
                self._access._check_session_and_permission(  # noqa: SLF001
                    claims, session, Permission.PAPER_APPROVE_RELEASE, require_mfa=True
                )
            except AuthorizationError as exc:
                raise CryptoSecurityError(str(exc)) from exc
            if session.user_id != share.trustee_id:
                raise CryptoSecurityError("Mismatched trustee session for share")
            if share.paper_id != paper_id or share.approval_context != approval_context:
                raise CryptoSecurityError("Share is bound to a different paper or approval context")
            if share.share_index in revoked:
                raise CryptoSecurityError(f"Revoked share {share.share_index} rejected")
            if share.share_index in seen_indices or share.trustee_id in seen_trustees:
                raise CryptoSecurityError("Duplicate trustee or share index rejected")

            expected_mac = self._compute_mac(
                share.paper_id, share.trustee_id, share.approval_context, share.share_index, share.share_bytes
            )
            if not hmac.compare_digest(share.binding_mac, expected_mac):
                raise CryptoSecurityError("Invalid or tampered threshold share")

            seen_indices.add(share.share_index)
            seen_trustees.add(share.trustee_id)
            valid_pairs.append((share.share_index, share.share_bytes))

        return _shamir_reconstruct(valid_pairs[:3])
