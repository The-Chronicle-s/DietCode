"""Stage 3: Per-Centre Dispatch with X25519 Key Agreement, Shamir Shards & 154B Offline Token."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from auth_access import AccessController, AuthorizationError
from crypto_security import AdvancedKMSProvider, NonceGuard, aes_256_gcm_decrypt, aes_256_gcm_encrypt
from security_monitoring import GhostCommandEngine, IncidentSeverity

from .approval_gate import PaperApprovalGate
from .generator import BalancedCentrePaper
from .merkle import MerkleCommitmentTree
from .persistence import WorkflowDatabase
from .split_vault import SplitQuestionVault
from integration.threshold_key_demo import _shamir_reconstruct, _shamir_split_3_of_5


# 154-byte compact offline authorisation:
# version(1) + mode(1) + centre_hash(16) + paper_hash(8) + valid_from(8) + expires_at(8)
# + ephemeral_x25519_pub(32) + nonce(12) + counter(4) + ed25519_sig(64) = 154 bytes
_OFFLINE_HEADER_STRUCT = struct.Struct("!BB16s8sQQ32s12sI")
_OFFLINE_FULL_STRUCT = struct.Struct("!BB16s8sQQ32s12sI64s")
DOMAIN_DISPATCH_TOKEN = "ghostpaper.dispatch.offline.v1"


class DispatchError(Exception):
    """Raised on dispatch policy, X25519, Shamir shard, or offline token failure."""


def generate_x25519_keypair() -> Tuple[bytes, bytes]:
    """Generate real Curve25519 (private_pem, raw_32_pub) using OpenSSL."""
    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = os.path.join(tmpdir, "x_priv.pem")
        pub_path = os.path.join(tmpdir, "x_pub.der")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "x25519", "-out", priv_path],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", priv_path, "-pubout", "-outform", "DER", "-out", pub_path],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with open(priv_path, "rb") as f1, open(pub_path, "rb") as f2:
            der = f2.read()
            # SubjectPublicKeyInfo for X25519 is 44 bytes; last 32 bytes are the raw public key
            return f1.read(), der[-32:]


def x25519_derive_shared_key(private_pem: bytes, peer_raw_pub_32: bytes, context: bytes) -> bytes:
    """Derive a 32-byte AES-256 key via real OpenSSL X25519 ECDH + HKDF-style SHA-256."""
    if len(peer_raw_pub_32) != 32:
        raise DispatchError("X25519 public key must be 32 bytes")
    # ASN.1 SPKI prefix for X25519 (12 bytes): 302a300506032b656e032100
    spki_prefix = bytes.fromhex("302a300506032b656e032100")
    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = os.path.join(tmpdir, "priv.pem")
        pub_path = os.path.join(tmpdir, "peer.pem")
        peer_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(spki_prefix + peer_raw_pub_32).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        ).encode("ascii")
        with open(priv_path, "wb") as f1, open(pub_path, "wb") as f2:
            f1.write(private_pem)
            f2.write(peer_pem)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-derive", "-inkey", priv_path, "-peerkey", pub_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if proc.returncode != 0 or len(proc.stdout) != 32:
            raise DispatchError("X25519 key agreement failed")
        return hmac.new(proc.stdout, b"x25519-aes256:" + context, hashlib.sha256).digest()


@dataclass(frozen=True)
class HashedShamirShard:
    share_index: int
    share_bytes_b64: str
    shard_sha256: str


@dataclass(frozen=True)
class CentreEncryptedBundle:
    centre_id: str
    paper_id: str
    merkle_root: str
    is_offline: bool
    iv_b64: str
    ciphertext_b64: str
    auth_tag_b64: str
    shamir_shards: Tuple[HashedShamirShard, ...]
    offline_token_bytes: bytes
    offline_wrapped_key_b64: str
    offline_key_iv_b64: str
    offline_key_tag_b64: str
    ml_kem_768_supported: bool
    key_establishment_note: str
    delivery_status: str = "DELIVERED"


def bundle_to_dict(b: CentreEncryptedBundle) -> Dict[str, object]:
    return {
        "centre_id": b.centre_id,
        "paper_id": b.paper_id,
        "merkle_root": b.merkle_root,
        "is_offline": b.is_offline,
        "iv_b64": b.iv_b64,
        "ciphertext_b64": b.ciphertext_b64,
        "auth_tag_b64": b.auth_tag_b64,
        "shamir_shards": [
            {
                "share_index": s.share_index,
                "share_bytes_b64": s.share_bytes_b64,
                "shard_sha256": s.shard_sha256,
            }
            for s in b.shamir_shards
        ],
        "offline_token_b64": base64.b64encode(b.offline_token_bytes).decode("ascii"),
        "offline_wrapped_key_b64": b.offline_wrapped_key_b64,
        "offline_key_iv_b64": b.offline_key_iv_b64,
        "offline_key_tag_b64": b.offline_key_tag_b64,
        "ml_kem_768_supported": b.ml_kem_768_supported,
        "key_establishment_note": b.key_establishment_note,
        "delivery_status": b.delivery_status,
    }


def bundle_from_dict(d: Dict[str, object]) -> CentreEncryptedBundle:
    shards = tuple(
        HashedShamirShard(
            share_index=int(s["share_index"]),  # type: ignore[index]
            share_bytes_b64=str(s["share_bytes_b64"]),  # type: ignore[index]
            shard_sha256=str(s["shard_sha256"]),  # type: ignore[index]
        )
        for s in d["shamir_shards"]  # type: ignore[attr-defined]
    )
    return CentreEncryptedBundle(
        centre_id=str(d["centre_id"]),
        paper_id=str(d["paper_id"]),
        merkle_root=str(d["merkle_root"]),
        is_offline=bool(d["is_offline"]),
        iv_b64=str(d["iv_b64"]),
        ciphertext_b64=str(d["ciphertext_b64"]),
        auth_tag_b64=str(d["auth_tag_b64"]),
        shamir_shards=shards,
        offline_token_bytes=base64.b64decode(str(d.get("offline_token_b64", ""))),
        offline_wrapped_key_b64=str(d.get("offline_wrapped_key_b64", "")),
        offline_key_iv_b64=str(d.get("offline_key_iv_b64", "")),
        offline_key_tag_b64=str(d.get("offline_key_tag_b64", "")),
        ml_kem_768_supported=bool(d.get("ml_kem_768_supported", False)),
        key_establishment_note=str(d.get("key_establishment_note", "")),
        delivery_status=str(d.get("delivery_status", "DELIVERED")),
    )


class CentreDispatchService:
    """Dispatches independently encrypted centre bundles (80% online Shamir / 20% offline X25519)."""

    TRANSPORT_ADAPTER_LABEL = "Local Centre-Server Simulation Adapter (SQLite + in-process HTTP)"

    def __init__(
        self,
        kms: AdvancedKMSProvider,
        access_controller: AccessController,
        command: GhostCommandEngine,
        db: Optional[WorkflowDatabase] = None,
    ) -> None:
        self._kms = kms
        self._access = access_controller
        self._command = command
        self._db = db
        self._nonce_guard = NonceGuard()
        self._lock = threading.Lock()
        self._centre_x25519_keys: Dict[str, Tuple[bytes, bytes]] = {}
        self._bundles: Dict[str, CentreEncryptedBundle] = {}
        self._bundles_b: Dict[str, CentreEncryptedBundle] = {}
        self._counter = 0
        if self._db is not None:
            self._load_from_db()

    def _load_from_db(self) -> None:
        if self._db is None:
            return
        saved_keys = self._db.get_config("centre_x25519_keys", {})
        if isinstance(saved_keys, dict):
            for cid, pair in saved_keys.items():
                self._centre_x25519_keys[cid] = (
                    base64.b64decode(pair["priv_b64"]),
                    base64.b64decode(pair["pub_b64"]),
                )
        self._counter = int(self._db.get_config("dispatch_counter", 0) or 0)
        for rec in self._db.load_centre_dispatch_records():
            cid = rec["centre_id"]
            raw_a = rec.get("bundle_a_json")
            if raw_a and raw_a != "{}":
                parsed_a = json.loads(raw_a)
                if "shamir_shards" in parsed_a:
                    self._bundles[cid] = bundle_from_dict(parsed_a)
            raw_b = rec.get("bundle_b_json")
            if raw_b and raw_b != "{}":
                parsed_b = json.loads(raw_b)
                if "shamir_shards" in parsed_b:
                    self._bundles_b[cid] = bundle_from_dict(parsed_b)

    def _save_x25519_keys(self) -> None:
        if self._db is None:
            return
        encoded = {
            cid: {
                "priv_b64": base64.b64encode(priv).decode("ascii"),
                "pub_b64": base64.b64encode(pub).decode("ascii"),
            }
            for cid, (priv, pub) in self._centre_x25519_keys.items()
        }
        self._db.set_config("centre_x25519_keys", encoded)

    def get_or_create_centre_x25519(self, centre_id: str) -> Tuple[bytes, bytes]:
        with self._lock:
            if centre_id not in self._centre_x25519_keys:
                self._centre_x25519_keys[centre_id] = generate_x25519_keypair()
                self._save_x25519_keys()
            return self._centre_x25519_keys[centre_id]

    def dispatch_all(
        self,
        papers: Sequence[BalancedCentrePaper],
        tree: MerkleCommitmentTree,
        vault: SplitQuestionVault,
        perms_by_centre: Dict[str, Dict[str, Tuple[str, ...]]],
        signing_key_id: str,
        actor_id: str,
        quorum_approvals_count: int,
        release_time_utc: datetime,
        now_utc: Optional[datetime] = None,
        valid_window_seconds: int = 14400,
    ) -> List[CentreEncryptedBundle]:
        if quorum_approvals_count < 3:
            raise AuthorizationError("Dispatch blocked: 3-of-5 trustee quorum is required")
        cur = now_utc or datetime.now(timezone.utc)
        if cur < release_time_utc:
            raise AuthorizationError("Dispatch blocked: current time is before scheduled release time T")

        total = len(papers)
        offline_count = max(1, round(total * 0.20)) if total >= 5 else 0
        online_cutoff = total - offline_count

        from .generator import OptionPermutator

        bundles: List[CentreEncryptedBundle] = []
        valid_from = int(cur.timestamp())
        expires_at = valid_from + valid_window_seconds
        decrypted_cache: Dict[str, Dict[str, Any]] = {}

        try:
            for idx, paper in enumerate(papers):
                is_offline = idx >= online_cutoff
                centre_id = paper.centre_id

                # Build per-centre permuted paper payload from EncryptedContentVault
                questions_payload = []
                for q_num, qid in enumerate(paper.question_ids, start=1):
                    raw_q = decrypted_cache.get(qid)
                    if raw_q is None:
                        raw_q = vault.decrypt_question_authorized(qid)
                        decrypted_cache[qid] = raw_q
                    permuted = OptionPermutator.apply_permutation_to_question(raw_q, perms_by_centre[centre_id][qid])
                    questions_payload.append({"number": q_num, "question_id": qid, **permuted})

                plaintext_bundle = json.dumps(
                    {
                        "centre_id": centre_id,
                        "paper_id": paper.paper_id,
                        "merkle_root": tree.root_hex,
                        "total_marks": paper.total_marks,
                        "average_difficulty": paper.average_difficulty,
                        "questions": questions_payload,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")

                paper_key = secrets.token_bytes(32)
                aad = f"dispatch:{centre_id}:{paper.paper_id}:{tree.root_hex}".encode("utf-8")
                iv, ct, tag = aes_256_gcm_encrypt(
                    paper_key, plaintext_bundle, aad, nonce_guard=self._nonce_guard, key_id=f"disp:{centre_id}"
                )

                # 3-of-5 Shamir shards with SHA-256 integrity hashes
                raw_shards = _shamir_split_3_of_5(paper_key)
                hashed_shards = tuple(
                    HashedShamirShard(
                        share_index=s_idx,
                        share_bytes_b64=base64.b64encode(s_bytes).decode("ascii"),
                        shard_sha256=hashlib.sha256(s_bytes).hexdigest(),
                    )
                    for s_idx, s_bytes in raw_shards
                )

                # Offline X25519 pre-staged key envelope + 154-byte compact signed token
                offline_tok = b""
                wrapped_k_b64 = ""
                k_iv_b64 = ""
                k_tag_b64 = ""
                if is_offline:
                    _, centre_pub = self.get_or_create_centre_x25519(centre_id)
                    eph_priv, eph_pub = generate_x25519_keypair()
                    shared_k = x25519_derive_shared_key(eph_priv, centre_pub, f"{centre_id}:{paper.paper_id}".encode())
                    k_iv, k_ct, k_tag = aes_256_gcm_encrypt(shared_k, paper_key, aad)
                    wrapped_k_b64 = base64.b64encode(k_ct).decode("ascii")
                    k_iv_b64 = base64.b64encode(k_iv).decode("ascii")
                    k_tag_b64 = base64.b64encode(k_tag).decode("ascii")

                    with self._lock:
                        self._counter += 1
                        cnt = self._counter
                    c_hash = hashlib.sha256(centre_id.encode("utf-8")).digest()[:16]
                    p_hash = hashlib.sha256(paper.paper_id.encode("utf-8")).digest()[:8]
                    nonce = secrets.token_bytes(12)
                    header = _OFFLINE_HEADER_STRUCT.pack(1, 1, c_hash, p_hash, valid_from, expires_at, eph_pub, nonce, cnt)
                    sig = self._kms.sign(signing_key_id, actor_id, DOMAIN_DISPATCH_TOKEN, header)
                    offline_tok = _OFFLINE_FULL_STRUCT.pack(1, 1, c_hash, p_hash, valid_from, expires_at, eph_pub, nonce, cnt, sig)

                bundle = CentreEncryptedBundle(
                    centre_id=centre_id,
                    paper_id=paper.paper_id,
                    merkle_root=tree.root_hex,
                    is_offline=is_offline,
                    iv_b64=base64.b64encode(iv).decode("ascii"),
                    ciphertext_b64=base64.b64encode(ct).decode("ascii"),
                    auth_tag_b64=base64.b64encode(tag).decode("ascii"),
                    shamir_shards=hashed_shards,
                    offline_token_bytes=offline_tok,
                    offline_wrapped_key_b64=wrapped_k_b64,
                    offline_key_iv_b64=k_iv_b64,
                    offline_key_tag_b64=k_tag_b64,
                    ml_kem_768_supported=False,
                    key_establishment_note="X25519 ECDH (OpenSSL); ML-KEM-768 unavailable (cryptography>=48 not installed).",
                )
                bundles.append(bundle)
                with self._lock:
                    self._bundles[centre_id] = bundle
        finally:
            decrypted_cache.clear()

        self._command.ingest_event(
            event_id=f"disp-{tree.root_hex[:10]}-{total}",
            source_module="M5_HARDWARE",
            category="DISPATCH",
            severity=IncidentSeverity.LOW,
            action="centres_dispatched",
            result="ALLOW",
            correlation_id=tree.root_hex[:16],
            actor_id=actor_id,
            metadata={"total_centres": total, "offline_centres": offline_count, "online_centres": total - offline_count},
        )
        return bundles

    def get_bundle(self, centre_id: str) -> Optional[CentreEncryptedBundle]:
        with self._lock:
            return self._bundles.get(centre_id)

    def get_bundle_b(self, centre_id: str) -> Optional[CentreEncryptedBundle]:
        with self._lock:
            return self._bundles_b.get(centre_id)

    def list_bundles(self) -> List[CentreEncryptedBundle]:
        with self._lock:
            return list(self._bundles.values())

    def dispatch_ab_to_centres(
        self,
        papers_a: Sequence[BalancedCentrePaper],
        tree_a: MerkleCommitmentTree,
        perms_a: Dict[str, Dict[str, Tuple[str, ...]]],
        papers_b: Sequence[BalancedCentrePaper],
        tree_b: MerkleCommitmentTree,
        perms_b: Dict[str, Dict[str, Tuple[str, ...]]],
        vault: SplitQuestionVault,
        signing_key_id: str,
        actor_id: str,
        quorum_approvals_count: int,
        release_time_utc: datetime,
        idempotency_key: str = "",
        now_utc: Optional[datetime] = None,
        valid_window_seconds: int = 14400,
    ) -> Dict[str, Any]:
        """Idempotently dispatch encrypted Paper A + Paper B to all centres and persist acknowledgements."""
        if quorum_approvals_count < 3:
            raise AuthorizationError("Dispatch blocked: 3-of-5 trustee quorum is required")
        cur = now_utc or datetime.now(timezone.utc)
        if cur < release_time_utc:
            raise AuthorizationError("Dispatch blocked: current time is before scheduled release time T")
        if len(papers_a) != len(papers_b) or not papers_a:
            raise DispatchError("Both Paper A and Paper B must be generated with matching centre counts before dispatch")

        by_centre_b = {p.centre_id: p for p in papers_b}
        existing_records = (
            {r["centre_id"]: r for r in self._db.load_centre_dispatch_records()}
            if self._db is not None
            else {}
        )

        # Idempotency check: if all centres already DELIVERED/ACKNOWLEDGED with same fingerprints, do not re-dispatch
        fp_a_map = {p.centre_id: tree_a.hash_leaf(tree_a.canonicalize_paper(p)) for p in papers_a}
        fp_b_map = {p.centre_id: tree_b.hash_leaf(tree_b.canonicalize_paper(p)) for p in papers_b}
        all_already_acked = (
            len(existing_records) == len(papers_a)
            and all(
                existing_records.get(p.centre_id, {}).get("dispatch_status") in ("DELIVERED", "ACKNOWLEDGED")
                and existing_records.get(p.centre_id, {}).get("paper_a_fingerprint") == fp_a_map[p.centre_id]
                and existing_records.get(p.centre_id, {}).get("paper_b_fingerprint") == fp_b_map[p.centre_id]
                for p in papers_a
            )
        )
        if all_already_acked:
            return {
                "idempotent_replay": True,
                "newly_dispatched": 0,
                "total_dispatched": len(papers_a),
                "online_count": sum(1 for r in existing_records.values() if r["mode"] == "ONLINE"),
                "offline_count": sum(1 for r in existing_records.values() if r["mode"] == "OFFLINE"),
                "transport_adapter": self.TRANSPORT_ADAPTER_LABEL,
                "ml_kem_768_supported": False,
                "key_establishment_note": "X25519 ECDH (OpenSSL); ML-KEM-768 unavailable (cryptography>=48 not installed).",
            }

        # Dispatch Paper A and Paper B bundles independently
        bundles_a = self.dispatch_all(
            papers=papers_a,
            tree=tree_a,
            vault=vault,
            perms_by_centre=perms_a,
            signing_key_id=signing_key_id,
            actor_id=actor_id,
            quorum_approvals_count=quorum_approvals_count,
            release_time_utc=release_time_utc,
            now_utc=cur,
            valid_window_seconds=valid_window_seconds,
        )
        # Preserve Paper A bundles and build Paper B bundles into _bundles_b
        saved_a = dict(self._bundles)
        bundles_b = self.dispatch_all(
            papers=papers_b,
            tree=tree_b,
            vault=vault,
            perms_by_centre=perms_b,
            signing_key_id=signing_key_id,
            actor_id=actor_id,
            quorum_approvals_count=quorum_approvals_count,
            release_time_utc=release_time_utc,
            now_utc=cur,
            valid_window_seconds=valid_window_seconds,
        )
        with self._lock:
            self._bundles = saved_a
            self._bundles_b = {b.centre_id: b for b in bundles_b}
            if self._db is not None:
                self._db.set_config("dispatch_counter", self._counter)

        b_by_cid = {b.centre_id: b for b in bundles_b}
        ack_ts = cur.isoformat()
        rel_iso = release_time_utc.isoformat()
        rows_to_save: List[Dict[str, Any]] = []
        for ba in bundles_a:
            cid = ba.centre_id
            bb = b_by_cid[cid]
            pb = by_centre_b[cid]
            prev = existing_records.get(cid, {})
            rows_to_save.append(
                {
                    "centre_id": cid,
                    "centre_name": f"Examination Centre {cid.split('-')[-1]}",
                    "mode": "OFFLINE" if ba.is_offline else "ONLINE",
                    "paper_a_id": ba.paper_id,
                    "paper_b_id": bb.paper_id,
                    "paper_a_fingerprint": fp_a_map[cid],
                    "paper_b_fingerprint": fp_b_map[cid],
                    "encryption_status": "AES-256-GCM_ENCRYPTED",
                    "trustee_approval_status": f"QUORUM_MET ({quorum_approvals_count}/5)",
                    "dispatch_status": "ACKNOWLEDGED",
                    "ack_status": "ACKNOWLEDGED",
                    "ack_timestamp": ack_ts,
                    "last_verified_timestamp": prev.get("last_verified_timestamp", ""),
                    "merkle_verified": prev.get("merkle_verified", 0),
                    "encryption_verified": prev.get("encryption_verified", 0),
                    "release_authorized": prev.get("release_authorized", 0),
                    "release_time_iso": rel_iso,
                    "bundle_a_json": json.dumps(bundle_to_dict(ba), separators=(",", ":")),
                    "bundle_b_json": json.dumps(bundle_to_dict(bb), separators=(",", ":")),
                    "delivery_attempts": int(prev.get("delivery_attempts", 0)) + 1,
                    "idempotency_key": idempotency_key or f"disp-{tree_a.root_hex[:8]}-{tree_b.root_hex[:8]}",
                    "last_error": "",
                }
            )
        if self._db is not None:
            self._db.save_centre_dispatch_records(rows_to_save)
            self._db.save_kms_state(self._kms)

        return {
            "idempotent_replay": False,
            "newly_dispatched": len(rows_to_save),
            "total_dispatched": len(rows_to_save),
            "online_count": sum(1 for b in bundles_a if not b.is_offline),
            "offline_count": sum(1 for b in bundles_a if b.is_offline),
            "transport_adapter": self.TRANSPORT_ADAPTER_LABEL,
            "ml_kem_768_supported": False,
            "key_establishment_note": bundles_a[0].key_establishment_note if bundles_a else "",
        }

    def dispatch_variant_to_centres(
        self,
        variant: str,
        papers: Sequence[BalancedCentrePaper],
        tree: MerkleCommitmentTree,
        perms: Dict[str, Dict[str, Tuple[str, ...]]],
        vault: SplitQuestionVault,
        signing_key_id: str,
        actor_id: str,
        quorum_approvals_count: int,
        release_time_utc: datetime,
        now_utc: Optional[datetime] = None,
        valid_window_seconds: int = 14400,
    ) -> Dict[str, Any]:
        """Idempotently dispatch a single paper variant ('A' or 'B') independently to all centres."""
        var = variant.upper()
        if var not in ("A", "B"):
            raise DispatchError("Variant must be 'A' or 'B'")
        if quorum_approvals_count < 3:
            raise AuthorizationError(f"Dispatch blocked: 3-of-5 trustee quorum is required for Paper {var}")
        cur = now_utc or datetime.now(timezone.utc)
        if cur < release_time_utc:
            raise AuthorizationError("Dispatch blocked: current time is before scheduled release time T")
        if not papers:
            raise DispatchError(f"Paper {var} must be generated before dispatch")

        saved_a = dict(self._bundles)
        saved_b = dict(self._bundles_b)
        existing_records = (
            {r["centre_id"]: r for r in self._db.load_centre_dispatch_records()}
            if self._db is not None
            else {}
        )
        fp_map = {p.centre_id: tree.hash_leaf(tree.canonicalize_paper(p)) for p in papers}
        bundles = self.dispatch_all(
            papers=papers,
            tree=tree,
            vault=vault,
            perms_by_centre=perms,
            signing_key_id=signing_key_id,
            actor_id=actor_id,
            quorum_approvals_count=quorum_approvals_count,
            release_time_utc=release_time_utc,
            now_utc=cur,
            valid_window_seconds=valid_window_seconds,
        )
        with self._lock:
            if var == "A":
                self._bundles = {b.centre_id: b for b in bundles}
                self._bundles_b = saved_b
            else:
                self._bundles = saved_a
                self._bundles_b = {b.centre_id: b for b in bundles}
            if self._db is not None:
                self._db.set_config("dispatch_counter", self._counter)

        ack_ts = cur.isoformat()
        rel_iso = release_time_utc.isoformat()
        rows_to_save: List[Dict[str, Any]] = []
        for b in bundles:
            cid = b.centre_id
            prev = existing_records.get(cid, {})
            b_json = json.dumps(bundle_to_dict(b), separators=(",", ":"))
            rows_to_save.append(
                {
                    "centre_id": cid,
                    "centre_name": f"Examination Centre {cid.split('-')[-1]}",
                    "mode": "OFFLINE" if b.is_offline else "ONLINE",
                    "paper_a_id": b.paper_id if var == "A" else prev.get("paper_a_id", ""),
                    "paper_b_id": b.paper_id if var == "B" else prev.get("paper_b_id", ""),
                    "paper_a_fingerprint": fp_map[cid] if var == "A" else prev.get("paper_a_fingerprint", ""),
                    "paper_b_fingerprint": fp_map[cid] if var == "B" else prev.get("paper_b_fingerprint", ""),
                    "encryption_status": "AES-256-GCM_ENCRYPTED",
                    "trustee_approval_status": f"PAPER_{var}_QUORUM_MET ({quorum_approvals_count}/5)",
                    "dispatch_status": "ACKNOWLEDGED",
                    "ack_status": "ACKNOWLEDGED",
                    "ack_timestamp": ack_ts,
                    "last_verified_timestamp": prev.get("last_verified_timestamp", ""),
                    "merkle_verified": prev.get("merkle_verified", 0),
                    "encryption_verified": prev.get("encryption_verified", 0),
                    "release_authorized": prev.get("release_authorized", 0),
                    "release_time_iso": rel_iso,
                    "bundle_a_json": b_json if var == "A" else prev.get("bundle_a_json", "{}"),
                    "bundle_b_json": b_json if var == "B" else prev.get("bundle_b_json", "{}"),
                    "delivery_attempts": int(prev.get("delivery_attempts", 0)) + 1,
                    "idempotency_key": f"disp-{var}-{tree.root_hex[:8]}",
                    "last_error": "",
                }
            )
        if self._db is not None:
            self._db.save_centre_dispatch_records(rows_to_save)
            self._db.save_kms_state(self._kms)

        return {
            "variant": var,
            "idempotent_replay": False,
            "newly_dispatched": len(rows_to_save),
            "total_dispatched": len(rows_to_save),
            "online_count": sum(1 for b in bundles if not b.is_offline),
            "offline_count": sum(1 for b in bundles if b.is_offline),
            "transport_adapter": self.TRANSPORT_ADAPTER_LABEL,
            "ml_kem_768_supported": False,
            "key_establishment_note": bundles[0].key_establishment_note if bundles else "",
        }
