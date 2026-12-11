"""Stage 2: Trustee Seed Ceremony (Commit-Reveal Protocol, NOT a VRF)."""

import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from auth_access import AccessController, Permission, SessionRecord, TokenClaims
from network_security import SecurityGateway


class SeedCeremonyError(Exception):
    """Raised on invalid trustee commitment, reveal, duplicate, replay, or lock violation."""


@dataclass(frozen=True)
class CeremonyStatus:
    """Public status of the commit-reveal ceremony (never exposes trustee secrets)."""

    session_id: str
    session_nonce: str
    commit_count: int
    reveal_count: int
    committed_trustees: tuple[str, ...]
    revealed_trustees: tuple[str, ...]
    locked: bool
    derived_seed_fingerprint: str
    protocol_note: str = "SHA-256 Commit-Reveal Ceremony (not a Verifiable Random Function / VRF)."


class TrusteeSeedCeremony:
    """5-trustee commit-reveal ceremony requiring >= 3 distinct reveals to lock a generation seed."""

    def __init__(
        self,
        access_controller: AccessController,
        gateway: SecurityGateway,
        session_id: Optional[str] = None,
    ) -> None:
        self._access = access_controller
        self._gateway = gateway
        self._lock = threading.Lock()
        self.session_id = session_id or f"CER-{secrets.token_hex(6)}"
        self.session_nonce = secrets.token_hex(16)
        self._commitments: Dict[str, str] = {}
        self._reveals: Dict[str, str] = {}
        self._seen_nonces: Set[str] = set()
        self._locked: bool = False
        self._derived_seed: Optional[bytes] = None

    @staticmethod
    def compute_commitment(session_id: str, session_nonce: str, trustee_id: str, secret_hex: str) -> str:
        payload = f"{session_id}|{session_nonce}|{trustee_id}|{secret_hex}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _audit(self, event_type: str, action: str, actor_id: str, reason: str) -> None:
        self._gateway.logger.log_event(
            event_type=event_type,
            severity="INFO" if action == "ALLOW" else "HIGH",
            action=action,
            client_ip="internal-ceremony",
            method="CEREMONY",
            path=f"/internal/ceremony/{self.session_id}",
            reason=reason,
            details={"actor_id": actor_id, "session_id": self.session_id},
        )

    def _require_trustee(self, claims: TokenClaims, session: Optional[SessionRecord]) -> None:
        self._access._check_session_and_permission(  # noqa: SLF001
            claims, session, Permission.PAPER_APPROVE_RELEASE, require_mfa=True
        )

    def submit_commitment(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        commitment_hex: str,
        request_nonce: str,
    ) -> CeremonyStatus:
        self._require_trustee(claims, session)
        if not commitment_hex or len(commitment_hex) != 64:
            raise SeedCeremonyError("Commitment must be a 64-char SHA-256 hex digest")

        with self._lock:
            if self._locked:
                raise SeedCeremonyError("Seed ceremony is already locked")
            if not request_nonce or request_nonce in self._seen_nonces:
                raise SeedCeremonyError("Replayed or missing ceremony request nonce")
            if claims.user_id in self._commitments:
                self._audit("ceremony_duplicate_commit", "BLOCK", claims.user_id, "Duplicate trustee commitment rejected")
                raise SeedCeremonyError("Duplicate commitment from same trustee rejected")
            self._seen_nonces.add(request_nonce)
            self._commitments[claims.user_id] = commitment_hex.lower()

        self._audit("ceremony_commitment_recorded", "ALLOW", claims.user_id, "Trustee commitment recorded")
        return self.get_status()

    def reveal_secret(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        secret_hex: str,
        request_nonce: str,
    ) -> CeremonyStatus:
        self._require_trustee(claims, session)
        if not secret_hex or len(secret_hex) < 16:
            raise SeedCeremonyError("Reveal secret must be at least 16 hex characters")

        with self._lock:
            if self._locked:
                raise SeedCeremonyError("Seed ceremony is already locked")
            if not request_nonce or request_nonce in self._seen_nonces:
                raise SeedCeremonyError("Replayed or missing reveal request nonce")
            expected = self._commitments.get(claims.user_id)
            if expected is None:
                raise SeedCeremonyError("Trustee must submit commitment before revealing")
            if claims.user_id in self._reveals:
                raise SeedCeremonyError("Duplicate reveal from same trustee rejected")

            actual = self.compute_commitment(self.session_id, self.session_nonce, claims.user_id, secret_hex)
            if not hmac.compare_digest(actual, expected):
                self._audit("ceremony_reveal_mismatch", "BLOCK", claims.user_id, "Reveal does not match commitment")
                raise SeedCeremonyError("Revealed secret does not match prior SHA-256 commitment")

            self._seen_nonces.add(request_nonce)
            self._reveals[claims.user_id] = secret_hex

        self._audit("ceremony_secret_revealed", "ALLOW", claims.user_id, "Trustee reveal verified (secret not logged)")
        return self.get_status()

    def finalize_and_lock(self, claims: TokenClaims, session: Optional[SessionRecord]) -> CeremonyStatus:
        self._access.authorize_admin_operation(claims, session)
        with self._lock:
            if self._locked:
                raise SeedCeremonyError("Seed ceremony is already locked")
            if len(self._reveals) < 3:
                raise SeedCeremonyError("At least 3 distinct valid trustee reveals are required to lock seed")

            ordered_reveals = "|".join(f"{tid}:{self._reveals[tid]}" for tid in sorted(self._reveals.keys()))
            seed_material = f"{self.session_id}|{self.session_nonce}|{ordered_reveals}".encode("utf-8")
            self._derived_seed = hashlib.sha256(seed_material).digest()
            self._locked = True
            # Clear raw reveal secrets from memory best-effort after derivation
            self._reveals_count_snapshot = len(self._reveals)
            self._revealed_ids_snapshot = tuple(sorted(self._reveals.keys()))
            self._reveals.clear()

        self._audit("ceremony_seed_locked", "ALLOW", claims.user_id, "Deterministic generation seed derived and locked")
        return self.get_status()

    def get_locked_seed(self) -> bytes:
        with self._lock:
            if not self._locked or self._derived_seed is None:
                raise SeedCeremonyError("Trustee seed ceremony must be finalized and locked before generation")
            return self._derived_seed

    def get_status(self) -> CeremonyStatus:
        with self._lock:
            revealed_ids = (
                getattr(self, "_revealed_ids_snapshot", ())
                if self._locked
                else tuple(sorted(self._reveals.keys()))
            )
            fp = hashlib.sha256(self._derived_seed).hexdigest() if self._derived_seed else ""
            return CeremonyStatus(
                session_id=self.session_id,
                session_nonce=self.session_nonce,
                commit_count=len(self._commitments),
                reveal_count=len(revealed_ids),
                committed_trustees=tuple(sorted(self._commitments.keys())),
                revealed_trustees=revealed_ids,
                locked=self._locked,
                derived_seed_fingerprint=fp,
            )

    def to_state_dict(self) -> Dict[str, object]:
        with self._lock:
            revealed_ids = (
                list(getattr(self, "_revealed_ids_snapshot", ()))
                if self._locked
                else sorted(self._reveals.keys())
            )
            return {
                "session_id": self.session_id,
                "session_nonce": self.session_nonce,
                "commitments": dict(self._commitments),
                "reveals": revealed_ids if self._locked else dict(self._reveals),
                "locked": self._locked,
                "derived_seed_hex": self._derived_seed.hex() if self._derived_seed else "",
            }

    def load_state_dict(self, state: Dict[str, object]) -> None:
        with self._lock:
            self.session_id = str(state["session_id"])
            self.session_nonce = str(state["session_nonce"])
            self._commitments = dict(state["commitments"])  # type: ignore[arg-type]
            self._locked = bool(state["locked"])
            seed_hex = str(state.get("derived_seed_hex", ""))
            self._derived_seed = bytes.fromhex(seed_hex) if seed_hex else None
            if self._locked:
                self._reveals = {}
                revs = state["reveals"]
                self._revealed_ids_snapshot = tuple(revs) if isinstance(revs, list) else tuple(sorted(revs.keys()))  # type: ignore[union-attr]
            else:
                revs = state["reveals"]
                self._reveals = dict(revs) if isinstance(revs, dict) else {}
