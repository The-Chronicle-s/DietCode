"""Cryptographic Data Passport: signed paper-specific lifecycle provenance reusing Modules 4 & 9."""

import base64
import hashlib
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from crypto_security import AdvancedKMSProvider
from security_monitoring import GhostCommandEngine, IncidentSeverity


PASSPORT_EVENT_TYPES = frozenset(
    {
        "PAPER_CREATED",
        "PACKAGE_ENCRYPTED",
        "TRUSTEE_APPROVED",
        "CENTRE_ASSIGNED",
        "TRANSFER_RECEIPT",
        "OFFLINE_DEVICE_VERIFIED",
        "SCHEDULED_RELEASE",
        "POST_EXAM_VERIFIED",
    }
)


@dataclass(frozen=True)
class PassportEvent:
    """Single hash-chained and Ed25519-signed lifecycle provenance entry for a paper."""

    seq: int
    timestamp_iso: str
    event_type: str
    paper_id: str
    centre_id: str
    policy_result: str
    details_hash: str
    prev_hash: str
    record_hash: str
    signature_b64: str


class CryptographicDataPassport:
    """Maintains signed per-paper provenance and mirrors events to Module 9 Ghost Command."""

    DOMAIN_PASSPORT = "ghostpaper.ghostzero.passport.v1"

    def __init__(
        self,
        kms: AdvancedKMSProvider,
        signing_key_id: str,
        signer_actor_id: str,
        command_engine: GhostCommandEngine,
    ) -> None:
        self._kms = kms
        self._signing_key_id = signing_key_id
        self._signer_actor_id = signer_actor_id
        self._command = command_engine
        self._lock = threading.Lock()
        self._chains: Dict[str, List[PassportEvent]] = {}

    @staticmethod
    def _compute_hash(
        seq: int,
        ts_iso: str,
        event_type: str,
        paper_id: str,
        centre_id: str,
        policy_result: str,
        details_hash: str,
        prev_hash: str,
    ) -> str:
        payload = f"{seq}|{ts_iso}|{event_type}|{paper_id}|{centre_id}|{policy_result}|{details_hash}|{prev_hash}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def record_event(
        self,
        paper_id: str,
        event_type: str,
        centre_id: str = "",
        policy_result: str = "ALLOW",
        metadata_summary: str = "",
        correlation_id: Optional[str] = None,
    ) -> PassportEvent:
        if event_type not in PASSPORT_EVENT_TYPES:
            raise ValueError(f"Unsupported passport event_type: {event_type}")

        ts_iso = datetime.now(timezone.utc).isoformat()
        details_hash = hashlib.sha256(metadata_summary.encode("utf-8")).hexdigest()

        with self._lock:
            chain = self._chains.setdefault(paper_id, [])
            seq = len(chain) + 1
            prev_hash = chain[-1].record_hash if chain else ("0" * 64)
            rec_hash = self._compute_hash(
                seq, ts_iso, event_type, paper_id, centre_id, policy_result, details_hash, prev_hash
            )
            sig = self._kms.sign(
                key_id=self._signing_key_id,
                actor_id=self._signer_actor_id,
                domain=self.DOMAIN_PASSPORT,
                message=rec_hash.encode("ascii"),
            )
            ev = PassportEvent(
                seq=seq,
                timestamp_iso=ts_iso,
                event_type=event_type,
                paper_id=paper_id,
                centre_id=centre_id,
                policy_result=policy_result,
                details_hash=details_hash,
                prev_hash=prev_hash,
                record_hash=rec_hash,
                signature_b64=base64.b64encode(sig).decode("ascii"),
            )
            chain.append(ev)

        # Mirror into Module 9's central TamperEvidentAuditStore (no competing audit DB)
        self._command.ingest_event(
            event_id=f"psp-{paper_id}-{seq}-{rec_hash[:8]}",
            source_module="M7_GENERATION" if event_type in ("PAPER_CREATED", "CENTRE_ASSIGNED") else "M5_HARDWARE",
            category="DATA_PASSPORT",
            severity=IncidentSeverity.LOW if policy_result == "ALLOW" else IncidentSeverity.HIGH,
            action=event_type.lower(),
            result=policy_result,
            correlation_id=correlation_id or f"passport-{paper_id}",
            actor_id=self._signer_actor_id,
            centre_id=centre_id,
            paper_id=paper_id,
            source_timestamp_iso=ts_iso,
            metadata={"passport_seq": seq, "passport_hash": rec_hash},
        )
        return ev

    def verify_passport(self, paper_id: str) -> Tuple[bool, str]:
        with self._lock:
            chain = list(self._chains.get(paper_id, []))
        if not chain:
            return False, "Passport chain is empty"

        expected_seq = 1
        expected_prev = "0" * 64
        for ev in chain:
            if ev.seq != expected_seq:
                return False, f"Reordered or missing passport sequence at seq={ev.seq}"
            if ev.prev_hash != expected_prev:
                return False, f"Broken previous hash at seq={ev.seq}"
            computed = self._compute_hash(
                ev.seq,
                ev.timestamp_iso,
                ev.event_type,
                ev.paper_id,
                ev.centre_id,
                ev.policy_result,
                ev.details_hash,
                ev.prev_hash,
            )
            if ev.record_hash != computed:
                return False, f"Modified passport event at seq={ev.seq}"
            try:
                sig = base64.b64decode(ev.signature_b64)
            except Exception:
                return False, f"Invalid signature encoding at seq={ev.seq}"
            if not self._kms.verify(self._signing_key_id, self.DOMAIN_PASSPORT, computed.encode("ascii"), sig):
                return False, f"Invalid Ed25519 signature at seq={ev.seq}"
            expected_prev = computed
            expected_seq += 1

        return True, "OK"

    def get_events(self, paper_id: str) -> List[PassportEvent]:
        with self._lock:
            return list(self._chains.get(paper_id, []))
