"""Portal 2: Exam Centre Database Server (Merkle Verify, Shamir/Offline Unlock, RAM Session)."""

import base64
import hashlib
import json
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from crypto_security import AdvancedKMSProvider, aes_256_gcm_decrypt
from security_monitoring import GhostCommandEngine, IncidentSeverity

from .dispatch import (
    _OFFLINE_FULL_STRUCT,
    _OFFLINE_HEADER_STRUCT,
    DOMAIN_DISPATCH_TOKEN,
    CentreDispatchService,
    CentreEncryptedBundle,
    DispatchError,
    x25519_derive_shared_key,
)
from .merkle import MerkleCommitmentTree, MerkleVerificationResult
from .persistence import WorkflowDatabase
from integration.threshold_key_demo import _shamir_reconstruct


@dataclass
class CentreRAMSession:
    """Short-lived in-memory decrypted centre paper session (never persisted to disk)."""

    centre_id: str
    paper_id: str
    created_at_iso: str
    expires_at_epoch: float
    student_dispatch_enabled: bool
    decrypted_paper: Dict[str, Any]


class ExamCentreServerService:
    """Manages centre bundle verification, online/offline unlock, and RAM-only student dispatch."""

    def __init__(
        self,
        dispatch_service: CentreDispatchService,
        kms: AdvancedKMSProvider,
        signing_key_id: str,
        command: GhostCommandEngine,
        db: Optional[WorkflowDatabase] = None,
    ) -> None:
        self._dispatch = dispatch_service
        self._kms = kms
        self._signing_key_id = signing_key_id
        self._command = command
        self._db = db
        self._lock = threading.Lock()
        self._ram_sessions: Dict[str, CentreRAMSession] = {}
        self._seen_offline_nonces: Dict[str, Set[bytes]] = {}
        self._last_offline_counter: Dict[str, int] = {}

    def verify_centre_full(
        self,
        centre_id: str,
        tree_a: Optional[MerkleCommitmentTree],
        tree_b: Optional[MerkleCommitmentTree],
        release_time_utc: datetime,
        actor_id: str,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Independently verify centre binding, Paper A/B fingerprints, Merkle proofs, encryption, and release time T."""
        bundle_a = self._dispatch.get_bundle(centre_id)
        bundle_b = self._dispatch.get_bundle_b(centre_id)
        if (bundle_a is None or bundle_a.centre_id != centre_id) and (bundle_b is None or bundle_b.centre_id != centre_id):
            raise DispatchError(f"No Paper A or Paper B bundle assigned to {centre_id}")

        res_a_verified = False
        a_paper_id = ""
        if bundle_a is not None:
            if bundle_a.centre_id != centre_id:
                raise DispatchError(f"No Paper A bundle assigned to {centre_id}")
            if tree_a is None:
                raise DispatchError("Paper A Merkle tree not available")
            res_a = tree_a.verify_centre(centre_id)
            res_a_verified = res_a.verified
            a_paper_id = res_a.paper_id
            if not res_a.verified:
                raise DispatchError(f"Paper A Merkle verification failed for {centre_id}")

        res_b_verified = False
        b_paper_id = ""
        if bundle_b is not None:
            if bundle_b.centre_id != centre_id:
                raise DispatchError(f"No Paper B bundle assigned to {centre_id}")
            if tree_b is None:
                raise DispatchError("Paper B Merkle tree not available")
            res_b = tree_b.verify_centre(centre_id)
            res_b_verified = res_b.verified
            b_paper_id = res_b.paper_id
            if not res_b.verified:
                raise DispatchError(f"Paper B Merkle verification failed for {centre_id}")

        cur = now_utc or datetime.now(timezone.utc)
        release_time_arrived = cur >= release_time_utc
        verified_ts = cur.isoformat()
        dispatched_bundles = [bx for bx in (bundle_a, bundle_b) if bx is not None]
        enc_verified = bool(dispatched_bundles) and all(
            bool(bx.iv_b64 and bx.ciphertext_b64 and bx.auth_tag_b64) for bx in dispatched_bundles
        )
        merkle_ok = (res_a_verified if bundle_a is not None else True) and (
            res_b_verified if bundle_b is not None else True
        )

        if self._db is not None:
            rec = self._db.load_centre_dispatch_record(centre_id)
            already_auth = bool(rec and rec.get("release_authorized"))
            self._db.update_centre_verification(
                centre_id=centre_id,
                merkle_verified=merkle_ok,
                encryption_verified=enc_verified,
                release_authorized=already_auth,
                verified_timestamp=verified_ts,
            )

        self._command.ingest_event(
            event_id=f"cverify-{centre_id}-{secrets.token_hex(4)}",
            source_module="M5_HARDWARE",
            category="CENTRE_VERIFICATION",
            severity=IncidentSeverity.LOW,
            action="centre_full_verification",
            result="ALLOW",
            correlation_id=centre_id,
            actor_id=actor_id,
            centre_id=centre_id,
            paper_id=a_paper_id or b_paper_id,
            metadata={
                "paper_a_verified": res_a_verified,
                "paper_b_verified": res_b_verified,
                "paper_b_id": b_paper_id,
                "release_time_arrived": release_time_arrived,
            },
        )
        return {
            "centre_id": centre_id,
            "paper_a_verified": res_a_verified,
            "paper_b_verified": res_b_verified,
            "encryption_verified": enc_verified,
            "release_time_arrived": release_time_arrived,
            "release_time_iso": release_time_utc.isoformat(),
            "verified_timestamp": verified_ts,
            "status_label": "VERIFIED" if (merkle_ok and enc_verified) else "VERIFICATION_FAILED",
        }

    def verify_centre_merkle(self, centre_id: str, tree: MerkleCommitmentTree) -> MerkleVerificationResult:
        res = tree.verify_centre(centre_id)
        self._command.ingest_event(
            event_id=f"cmerkle-{centre_id}-{res.leaf_hash[:8]}",
            source_module="M5_HARDWARE",
            category="CENTRE_VERIFICATION",
            severity=IncidentSeverity.LOW if res.verified else IncidentSeverity.CRITICAL,
            action="centre_merkle_verify",
            result="ALLOW" if res.verified else "BLOCK",
            correlation_id=centre_id,
            centre_id=centre_id,
            paper_id=res.paper_id,
            metadata={"status": res.status_label},
        )
        return res

    def unlock_online_shamir(
        self,
        centre_id: str,
        provided_shards: Sequence[Tuple[int, str]],  # [(share_index, share_bytes_b64), ...]
        actor_id: str,
        ttl_seconds: int = 10800,
        release_time_utc: Optional[datetime] = None,
        now_utc: Optional[datetime] = None,
        variant: str = "A",
    ) -> CentreRAMSession:
        if release_time_utc is not None:
            cur = now_utc or datetime.now(timezone.utc)
            if cur < release_time_utc:
                raise DispatchError("Early release blocked: scheduled release time T has not arrived")
        bundle = self._dispatch.get_bundle_b(centre_id) if variant == "B" else self._dispatch.get_bundle(centre_id)
        if bundle is None:
            raise DispatchError(f"No encrypted bundle delivered for {centre_id}")
        if len(provided_shards) < 3:
            raise DispatchError("Online unlock requires at least 3 valid Shamir shards")

        expected_map = {s.share_index: s for s in bundle.shamir_shards}
        seen_idx: Set[int] = set()
        valid_pairs: List[Tuple[int, bytes]] = []

        for s_idx, s_b64 in provided_shards:
            if s_idx in seen_idx:
                raise DispatchError("Duplicate Shamir shard rejected")
            expected = expected_map.get(s_idx)
            if expected is None:
                raise DispatchError(f"Unknown shard index {s_idx}")
            raw_bytes = base64.b64decode(s_b64)
            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
            if actual_sha != expected.shard_sha256:
                self._command.ingest_event(
                    event_id=f"corrupt-shard-{centre_id}-{s_idx}-{secrets.token_hex(4)}",
                    source_module="M4_KMS",
                    category="SHARD_INTEGRITY",
                    severity=IncidentSeverity.HIGH,
                    action="corrupt_shamir_shard_rejected",
                    result="BLOCK",
                    correlation_id=centre_id,
                    actor_id=actor_id,
                    centre_id=centre_id,
                    paper_id=bundle.paper_id,
                    metadata={"shard_index": s_idx},
                )
                raise DispatchError(f"Corrupted Shamir shard #{s_idx} rejected (SHA-256 mismatch)")
            seen_idx.add(s_idx)
            valid_pairs.append((s_idx, raw_bytes))

        paper_key = _shamir_reconstruct(valid_pairs[:3])
        return self._decrypt_into_ram(bundle, paper_key, actor_id, "online_shamir", ttl_seconds)

    def unlock_offline_token(
        self,
        centre_id: str,
        offline_token_bytes: bytes,
        actor_id: str,
        now_utc: Optional[datetime] = None,
        ttl_seconds: int = 10800,
        release_time_utc: Optional[datetime] = None,
        variant: str = "A",
    ) -> CentreRAMSession:
        if release_time_utc is not None:
            cur = now_utc or datetime.now(timezone.utc)
            if cur < release_time_utc:
                raise DispatchError("Early release blocked: scheduled release time T has not arrived")
        bundle = self._dispatch.get_bundle_b(centre_id) if variant == "B" else self._dispatch.get_bundle(centre_id)
        if bundle is None or not bundle.is_offline:
            raise DispatchError(f"No offline bundle delivered for {centre_id}")
        if len(offline_token_bytes) != _OFFLINE_FULL_STRUCT.size:
            raise DispatchError(f"Invalid offline token length: {len(offline_token_bytes)}")

        ver, mode, c_hash, p_hash, valid_from, expires_at, eph_pub, nonce, cnt, sig = _OFFLINE_FULL_STRUCT.unpack(
            offline_token_bytes
        )
        header = _OFFLINE_HEADER_STRUCT.pack(ver, mode, c_hash, p_hash, valid_from, expires_at, eph_pub, nonce, cnt)
        if not self._kms.verify(self._signing_key_id, DOMAIN_DISPATCH_TOKEN, header, sig):
            raise DispatchError("Invalid offline token Ed25519 signature")

        if c_hash != hashlib.sha256(centre_id.encode("utf-8")).digest()[:16]:
            self._command.ingest_event(
                event_id=f"wrong-ctr-{centre_id}-{secrets.token_hex(4)}",
                source_module="M5_HARDWARE",
                category="TOKEN_REPLAY",
                severity=IncidentSeverity.CRITICAL,
                action="wrong_centre_token_rejected",
                result="BLOCK",
                correlation_id=centre_id,
                actor_id=actor_id,
                centre_id=centre_id,
                paper_id=bundle.paper_id,
            )
            raise DispatchError("Wrong-centre offline token rejected")
        if p_hash != hashlib.sha256(bundle.paper_id.encode("utf-8")).digest()[:8]:
            raise DispatchError("Offline token paper binding mismatch")

        now_epoch = int((now_utc or datetime.now(timezone.utc)).timestamp())
        if now_epoch < valid_from:
            raise DispatchError("Offline token not yet valid")
        if now_epoch >= expires_at:
            raise DispatchError("Offline token expired")

        with self._lock:
            seen = self._seen_offline_nonces.setdefault(centre_id, set())
            last_c = self._last_offline_counter.get(centre_id, 0)
            if nonce in seen or cnt <= last_c:
                raise DispatchError("Replayed offline token nonce or counter")
            seen.add(nonce)
            self._last_offline_counter[centre_id] = cnt
        if self._db is not None:
            tok_hash = hashlib.sha256(offline_token_bytes).hexdigest()
            if not self._db.mark_offline_token_used(tok_hash, centre_id):
                raise DispatchError("Replayed offline token rejected (persisted token registry)")

        centre_priv, _ = self._dispatch.get_or_create_centre_x25519(centre_id)
        shared_k = x25519_derive_shared_key(centre_priv, eph_pub, f"{centre_id}:{bundle.paper_id}".encode())
        aad = f"dispatch:{centre_id}:{bundle.paper_id}:{bundle.merkle_root}".encode("utf-8")
        paper_key = aes_256_gcm_decrypt(
            shared_k,
            base64.b64decode(bundle.offline_key_iv_b64),
            base64.b64decode(bundle.offline_wrapped_key_b64),
            base64.b64decode(bundle.offline_key_tag_b64),
            aad,
        )
        return self._decrypt_into_ram(bundle, paper_key, actor_id, "offline_x25519_token", ttl_seconds)

    def _decrypt_into_ram(
        self,
        bundle: CentreEncryptedBundle,
        paper_key: bytes,
        actor_id: str,
        method: str,
        ttl_seconds: int,
    ) -> CentreRAMSession:
        aad = f"dispatch:{bundle.centre_id}:{bundle.paper_id}:{bundle.merkle_root}".encode("utf-8")
        pt = aes_256_gcm_decrypt(
            paper_key,
            base64.b64decode(bundle.iv_b64),
            base64.b64decode(bundle.ciphertext_b64),
            base64.b64decode(bundle.auth_tag_b64),
            aad,
        )
        paper_dict = json.loads(pt.decode("utf-8"))
        now = datetime.now(timezone.utc)
        sess = CentreRAMSession(
            centre_id=bundle.centre_id,
            paper_id=bundle.paper_id,
            created_at_iso=now.isoformat(),
            expires_at_epoch=now.timestamp() + ttl_seconds,
            student_dispatch_enabled=True,
            decrypted_paper=paper_dict,
        )
        with self._lock:
            self._ram_sessions[bundle.centre_id] = sess

        if self._db is not None:
            self._db.update_centre_verification(
                centre_id=bundle.centre_id,
                merkle_verified=True,
                encryption_verified=True,
                release_authorized=True,
                verified_timestamp=now.isoformat(),
            )

        self._command.ingest_event(
            event_id=f"cunlock-{bundle.centre_id}-{secrets.token_hex(4)}",
            source_module="M5_HARDWARE",
            category="CENTRE_UNLOCK",
            severity=IncidentSeverity.LOW,
            action=f"centre_unlocked_{method}",
            result="ALLOW",
            correlation_id=bundle.centre_id,
            actor_id=actor_id,
            centre_id=bundle.centre_id,
            paper_id=bundle.paper_id,
        )
        return sess

    def get_active_ram_session(self, centre_id: str) -> Optional[CentreRAMSession]:
        with self._lock:
            sess = self._ram_sessions.get(centre_id)
            if sess is None:
                return None
            if datetime.now(timezone.utc).timestamp() >= sess.expires_at_epoch:
                del self._ram_sessions[centre_id]
                return None
            return sess

    def wipe_ram_session(self, centre_id: str, actor_id: str) -> bool:
        with self._lock:
            sess = self._ram_sessions.pop(centre_id, None)
        if sess is not None:
            sess.decrypted_paper.clear()
            self._command.ingest_event(
                event_id=f"cwipe-{centre_id}-{secrets.token_hex(4)}",
                source_module="M5_HARDWARE",
                category="CENTRE_CLEANUP",
                severity=IncidentSeverity.LOW,
                action="centre_ram_wiped",
                result="ALLOW",
                correlation_id=centre_id,
                actor_id=actor_id,
                centre_id=centre_id,
                paper_id=sess.paper_id,
            )
            return True
        return False

    def wipe_all_ram_sessions(self, actor_id: str) -> int:
        with self._lock:
            cids = list(self._ram_sessions.keys())
        count = 0
        for cid in cids:
            if self.wipe_ram_session(cid, actor_id):
                count += 1
        return count
