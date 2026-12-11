"""Stage 2: Domain-Separated Merkle Tree Commitments & Insider Tamper Simulation."""

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

from crypto_security import AdvancedKMSProvider
from security_monitoring import GhostCommandEngine, IncidentSeverity

from .generator import BalancedCentrePaper


@dataclass(frozen=True)
class MerkleProofStep:
    position: str  # "left" or "right"
    sibling_hash: str


@dataclass(frozen=True)
class MerkleVerificationResult:
    centre_id: str
    paper_id: str
    verified: bool
    status_label: str  # "VERIFIED" or "HASH MISMATCH"
    leaf_hash: str
    computed_root: str
    expected_root: str


class MerkleCommitmentTree:
    """Builds domain-separated SHA-256 Merkle commitments over centre assignments."""

    DOMAIN_MERKLE = "ghostpaper.merkle.root.v1"

    def __init__(self, papers: Sequence[BalancedCentrePaper]) -> None:
        if not papers:
            raise ValueError("Cannot build Merkle tree from empty paper list")
        self._papers_by_centre: Dict[str, BalancedCentrePaper] = {p.centre_id: p for p in papers}
        self._centres_ordered: List[str] = [p.centre_id for p in papers]
        self._leaf_hashes: List[str] = [self.hash_leaf(self.canonicalize_paper(p)) for p in papers]
        self._levels: List[List[str]] = self._build_levels(self._leaf_hashes)
        self.root_hex: str = self._levels[-1][0]
        self.root_signature_b64: str = ""

    @staticmethod
    def canonicalize_paper(paper: BalancedCentrePaper) -> bytes:
        doc = {
            "centre_id": paper.centre_id,
            "paper_id": paper.paper_id,
            "session_id": paper.session_id,
            "policy_version": paper.policy_version,
            "question_ids": list(paper.question_ids),
            "option_perm_commitments": paper.option_perm_commitments,
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def hash_leaf(canonical_bytes: bytes) -> str:
        return hashlib.sha256(b"\x00" + canonical_bytes).hexdigest()

    @staticmethod
    def hash_internal(left_hex: str, right_hex: str) -> str:
        return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()

    def _build_levels(self, leaves: List[str]) -> List[List[str]]:
        levels: List[List[str]] = [list(leaves)]
        cur = list(leaves)
        while len(cur) > 1:
            nxt: List[str] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if i + 1 < len(cur) else left
                nxt.append(self.hash_internal(left, right))
            levels.append(nxt)
            cur = nxt
        return levels

    def sign_and_audit_root(
        self,
        kms: AdvancedKMSProvider,
        signing_key_id: str,
        actor_id: str,
        command: GhostCommandEngine,
        session_id: str,
    ) -> str:
        sig = kms.sign(
            key_id=signing_key_id,
            actor_id=actor_id,
            domain=self.DOMAIN_MERKLE,
            message=self.root_hex.encode("ascii"),
        )
        self.root_signature_b64 = base64.b64encode(sig).decode("ascii")
        command.ingest_event(
            event_id=f"merkle-{session_id}-{self.root_hex[:10]}",
            source_module="M7_GENERATION",
            category="MERKLE_COMMITMENT",
            severity=IncidentSeverity.LOW,
            action="merkle_root_committed",
            result="ALLOW",
            correlation_id=session_id,
            actor_id=actor_id,
            metadata={"merkle_root": self.root_hex, "centre_count": len(self._centres_ordered)},
        )
        return self.root_signature_b64

    def get_inclusion_proof(self, centre_id: str) -> Tuple[str, List[MerkleProofStep]]:
        if centre_id not in self._papers_by_centre:
            raise KeyError(f"Centre not found in Merkle tree: {centre_id}")
        idx = self._centres_ordered.index(centre_id)
        leaf_hash = self._leaf_hashes[idx]
        proof: List[MerkleProofStep] = []

        for level in self._levels[:-1]:
            is_right = (idx % 2) == 1
            sibling_idx = idx - 1 if is_right else (idx + 1 if idx + 1 < len(level) else idx)
            proof.append(
                MerkleProofStep(
                    position="left" if is_right else "right",
                    sibling_hash=level[sibling_idx],
                )
            )
            idx //= 2
        return leaf_hash, proof

    @classmethod
    def compute_root_from_proof(cls, leaf_hash: str, proof: Sequence[MerkleProofStep]) -> str:
        cur = leaf_hash
        for step in proof:
            if step.position == "left":
                cur = cls.hash_internal(step.sibling_hash, cur)
            else:
                cur = cls.hash_internal(cur, step.sibling_hash)
        return cur

    def verify_centre(self, centre_id: str) -> MerkleVerificationResult:
        paper = self._papers_by_centre[centre_id]
        leaf_hash, proof = self.get_inclusion_proof(centre_id)
        computed = self.compute_root_from_proof(leaf_hash, proof)
        ok = computed == self.root_hex
        return MerkleVerificationResult(
            centre_id=centre_id,
            paper_id=paper.paper_id,
            verified=ok,
            status_label="VERIFIED" if ok else "HASH MISMATCH",
            leaf_hash=leaf_hash,
            computed_root=computed,
            expected_root=self.root_hex,
        )

    def simulate_insider_tamper(self, centre_id: str) -> MerkleVerificationResult:
        """Mutate a temporary copy of one question_id and verify against the original root (never mutates original)."""
        orig = self._papers_by_centre[centre_id]
        _, proof = self.get_inclusion_proof(centre_id)

        # Temporary copy with one altered question_id
        tampered_qids = list(orig.question_ids)
        tampered_qids[0] = f"{tampered_qids[0]}-TAMPERED"
        tampered_doc = {
            "centre_id": orig.centre_id,
            "paper_id": orig.paper_id,
            "session_id": orig.session_id,
            "policy_version": orig.policy_version,
            "question_ids": tampered_qids,
            "option_perm_commitments": orig.option_perm_commitments,
        }
        tampered_bytes = json.dumps(tampered_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        tampered_leaf = self.hash_leaf(tampered_bytes)
        computed = self.compute_root_from_proof(tampered_leaf, proof)
        ok = computed == self.root_hex
        return MerkleVerificationResult(
            centre_id=centre_id,
            paper_id=orig.paper_id,
            verified=ok,
            status_label="VERIFIED" if ok else "HASH MISMATCH",
            leaf_hash=tampered_leaf,
            computed_root=computed,
            expected_root=self.root_hex,
        )
