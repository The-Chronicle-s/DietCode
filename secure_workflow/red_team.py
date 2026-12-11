"""Persistent Red-Team Simulator executing 4 real backend attack demonstrations."""

import base64
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict

from auth_access import AuthorizationError
from security_monitoring import GhostCommandEngine, IncidentSeverity

from .centre_server import ExamCentreServerService
from .dispatch import CentreDispatchService, DispatchError
from .merkle import MerkleCommitmentTree
from integration.threshold_key_demo import _shamir_reconstruct


@dataclass(frozen=True)
class RedTeamResult:
    attack_id: str
    attack_name: str
    timestamp: str
    outcome: str  # "BLOCKED" or "DETECTED"
    evidence_ref: str
    audit_event_id: str
    detail: str


class RedTeamSimulatorService:
    """Executes real backend security checks for the 4 Red-Team demonstrations."""

    def __init__(
        self,
        dispatch: CentreDispatchService,
        centre_server: ExamCentreServerService,
        command: GhostCommandEngine,
    ) -> None:
        self._dispatch = dispatch
        self._centre = centre_server
        self._command = command

    def run_attack(
        self,
        attack_id: str,
        actor_id: str,
        tree: MerkleCommitmentTree | None,
        papers_by_centre: Dict[str, object],
    ) -> RedTeamResult:
        ts = datetime.now(timezone.utc).isoformat()
        ev_id = f"rt-{attack_id}-{secrets.token_hex(4)}"

        if attack_id == "premature_unlock":
            # Attempt dispatch with only 2 trustees (< 3 required)
            try:
                self._dispatch.dispatch_all(
                    papers=[],
                    tree=tree,  # type: ignore[arg-type]
                    vault=None,  # type: ignore[arg-type]
                    perms_by_centre={},
                    signing_key_id="k-gen",
                    actor_id=actor_id,
                    quorum_approvals_count=2,
                    release_time_utc=datetime.now(timezone.utc),
                )
                raise RuntimeError("Premature unlock should have been blocked")
            except AuthorizationError as exc:
                ev, _ = self._command.ingest_event(
                    ev_id, "M2_AUTH", "RED_TEAM", IncidentSeverity.HIGH, "red_team_premature_unlock", "BLOCK", ev_id, actor_id=actor_id
                )
                return RedTeamResult(
                    attack_id, "Premature Unlock (<3 Trustees)", ts, "BLOCKED", f"audit:{ev.record_hash[:12]}", ev.event_id, str(exc)
                )

        if attack_id == "insider_paper_swap":
            if tree is None:
                raise DispatchError("Generate balanced papers first to run Insider Paper Swap")
            cid = next(iter(papers_by_centre.keys()))
            res = tree.simulate_insider_tamper(cid)
            ev, _ = self._command.ingest_event(
                ev_id, "M7_GENERATION", "RED_TEAM", IncidentSeverity.CRITICAL, "red_team_insider_paper_swap", "BLOCK", ev_id, actor_id=actor_id, centre_id=cid
            )
            return RedTeamResult(
                attack_id,
                "Insider Paper Swap (Merkle Tamper)",
                ts,
                "DETECTED" if not res.verified else "FAILED",
                f"merkle:{res.leaf_hash[:12]}",
                ev.event_id,
                f"{res.status_label}: tampered leaf root != committed root {res.expected_root[:12]}...",
            )

        if attack_id == "offline_token_replay":
            bundles = self._dispatch.list_bundles()
            offline_b = next((b for b in bundles if b.is_offline), None)
            other_b = next((b for b in bundles if b.is_offline and b.centre_id != (offline_b.centre_id if offline_b else "")), None)
            if offline_b is None or other_b is None:
                raise DispatchError("Need at least 2 offline centres dispatched (e.g., >= 10 centres)")
            try:
                self._centre.unlock_offline_token(other_b.centre_id, offline_b.offline_token_bytes, actor_id)
                raise RuntimeError("Offline token replay should have been blocked")
            except DispatchError as exc:
                ev, _ = self._command.ingest_event(
                    ev_id, "M5_HARDWARE", "RED_TEAM", IncidentSeverity.CRITICAL, "red_team_offline_token_replay", "BLOCK", ev_id, actor_id=actor_id, centre_id=other_b.centre_id
                )
                return RedTeamResult(
                    attack_id,
                    "Offline Token Replay (Wrong Centre)",
                    ts,
                    "BLOCKED",
                    f"audit:{ev.record_hash[:12]}",
                    ev.event_id,
                    f"Submitted {offline_b.centre_id} token to {other_b.centre_id}: {exc}",
                )

        if attack_id == "corrupt_shamir_shard":
            bundles = self._dispatch.list_bundles()
            if not bundles:
                raise DispatchError("Dispatch papers first to run Corrupt Shamir Shard")
            b = bundles[0]
            # Corrupt shard #2
            s1 = b.shamir_shards[0]
            s2 = b.shamir_shards[1]
            s3 = b.shamir_shards[2]
            s4 = b.shamir_shards[3]
            raw_s2 = bytearray(base64.b64decode(s2.share_bytes_b64))
            raw_s2[0] ^= 0xFF
            corrupt_b64 = base64.b64encode(bytes(raw_s2)).decode("ascii")

            try:
                self._centre.unlock_online_shamir(
                    b.centre_id,
                    [(s1.share_index, s1.share_bytes_b64), (s2.share_index, corrupt_b64), (s3.share_index, s3.share_bytes_b64)],
                    actor_id,
                )
                raise RuntimeError("Corrupted shard should have been rejected")
            except DispatchError as exc:
                # Now verify reconstruction succeeds using the 3 remaining valid shares (1, 3, 4)
                sess = self._centre.unlock_online_shamir(
                    b.centre_id,
                    [(s1.share_index, s1.share_bytes_b64), (s3.share_index, s3.share_bytes_b64), (s4.share_index, s4.share_bytes_b64)],
                    actor_id,
                )
                ev, _ = self._command.ingest_event(
                    ev_id, "M4_KMS", "RED_TEAM", IncidentSeverity.HIGH, "red_team_corrupt_shamir_shard", "BLOCK", ev_id, actor_id=actor_id, centre_id=b.centre_id
                )
                return RedTeamResult(
                    attack_id,
                    "Corrupt Shamir Shard (#2)",
                    ts,
                    "BLOCKED & RECOVERED",
                    f"audit:{ev.record_hash[:12]}",
                    ev.event_id,
                    f"Corrupt shard #2 rejected ({exc}); reconstruction succeeded with valid shares (1, 3, 4) for {sess.paper_id}.",
                )

        raise DispatchError(f"Unknown Red-Team attack_id: {attack_id}")
