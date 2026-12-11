"""Thin HTTP/REST API adapter exposing GhostZeroOrchestrator (Modules 1-10) to the frontend.

Does NOT modify or duplicate Modules 1-10; delegates all security, auth, crypto,
paper generation, forensics, and monitoring directly to existing modules.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from auth_access import AuthenticationError, AuthorizationError, PaperReleaseState, Role, SessionRecord, TOTPVerifier, TokenClaims
from crypto_security import CryptoSecurityError, SignedTrusteeApproval
from hardware_security import (
    HardwareSecurityError,
    SimulatedSecureBootVerifier,
    SimulatedTEEAttestationProvider,
    SimulatedTPM2Provider,
    SimulatedTrustedClock,
    TrustedTimeError,
)
from integration import GhostZeroOrchestrator
from leak_forensics import ForensicSecurityError, LeakIntelligenceService
from paper_generation import PaperGenerationError, QuestionMetadata
from secure_workflow import (
    BalancedCentrePaper,
    BalancedGenerationError,
    BalancedPaperGenerator,
    BatchGenerationReport,
    CentreDispatchService,
    DispatchError,
    ExamCentreServerService,
    MerkleCommitmentTree,
    OptionPermutator,
    PaperApprovalGate,
    RedTeamSimulatorService,
    SeedCeremonyError,
    SplitQuestionVault,
    SplitVaultError,
    StudentCBTSessionService,
    TrusteeSeedCeremony,
    WorkflowDatabase,
    generate_demo_biology_csv,
    generate_demo_biology_dataset,
    parse_and_validate_csv,
    validate_biology_dataset,
)
from security_monitoring import IncidentSeverity, IncidentStatus
from secure_workflow.paper_tracker import (
    PaperTrackerAuthError,
    PaperTrackerReplayError,
    PaperTrackerService,
)


def build_synthetic_pool_3000() -> List[QuestionMetadata]:
    diff_map = {"EASY": 0.80, "MEDIUM": 0.55, "HARD": 0.30}
    labels = ("EASY", "MEDIUM", "HARD")
    return [
        QuestionMetadata(
            question_id=f"Q-{i + 1:04d}",
            topic_id=f"TOPIC-{(i // 300) + 1:02d}",
            setter_id=f"SETTER-{(i % 40) + 1:02d}",
            difficulty_label=labels[(i // 10) % 3],
            calibrated_p_value=diff_map[labels[(i // 10) % 3]],
        )
        for i in range(3000)
    ]


class NodeCryptoBridge:
    """Thin JSON-RPC bridge to the pure Node.js `node:crypto` security engine."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._seq = 0
        self._script_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "security_suite", "crypto_engine.mjs")
        )

    def _ensure_proc(self) -> subprocess.Popen:
        if self._proc is None or self._proc.poll() is not None:
            self._proc = subprocess.Popen(
                ["node", self._script_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        return self._proc

    def call(self, op: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self._lock:
            proc = self._ensure_proc()
            self._seq += 1
            req = {"id": self._seq, "op": op, "params": params or {}}
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError("Node crypto engine closed unexpectedly")
            resp = json.loads(line)
            if not resp.get("ok"):
                err = AuthorizationError(resp.get("error", "Crypto engine error"))
                setattr(err, "status_code", int(resp.get("statusCode", 400)))
                raise err
            return dict(resp.get("result") or {})

    def close(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            self._proc = None


class GhostPaperAPIRuntime:
    """Holds an initialized GhostZeroOrchestrator and synthetic demo state for local UI/tests."""

    def __init__(self, work_dir: Optional[str] = None) -> None:
        self._owns_tmpdir = work_dir is None
        self._tmpdir = tempfile.TemporaryDirectory() if work_dir is None else None
        self.work_dir = work_dir or self._tmpdir.name  # type: ignore[union-attr]
        signing_key = os.environ.get("GP_SIGNING_KEY", "local-dev-only-32-byte-signing-key-987654")
        self.gz = GhostZeroOrchestrator(self.work_dir, signing_key, admin_actor_id="u-adm-1")

        self.pool = build_synthetic_pool_3000()
        self.all_qids = {q.question_id for q in self.pool}
        self.centres_500 = [f"CTR-{i:03d}" for i in range(1, 501)]
        self.bank_text = {
            q.question_id: f"Question {q.question_id}: Evaluate {q.topic_id} by {q.setter_id} ({q.difficulty_label})."
            for q in self.pool
        }

        self.workflow_db = WorkflowDatabase(os.path.join(self.work_dir, "workflow_state.db"))
        kms_loaded = self.workflow_db.load_kms_state(self.gz.platform.kms)

        # Register synthetic demo accounts (passwords & TOTP secrets only in server memory)
        self.totp_secrets: Dict[str, str] = {}
        adm_sec = TOTPVerifier.generate_secret()
        self.totp_secrets["admin_1"] = adm_sec
        adm_pw = os.environ.get("GP_ADMIN_PASSWORD", "AdminPass!99")
        aud_pw = os.environ.get("GP_AUDITOR_PASSWORD", "AuditPass!77")
        set_pw = os.environ.get("GP_SETTER_PASSWORD", "SetterPass!11")
        ctr_pw = os.environ.get("GP_CENTRE_PASSWORD", "CentrePass!11")
        self.gz.platform.auth.register_user("u-adm-1", "admin_1", adm_pw, Role.ADMIN, mfa_secret=adm_sec)
        self.gz.platform.auth.register_user("u-aud-1", "auditor_1", aud_pw, Role.AUDITOR)
        self.gz.platform.auth.register_user("u-set-1", "setter_1", set_pw, Role.SETTER)
        self.gz.platform.auth.register_user("u-ctr-1", "centre_1", ctr_pw, Role.CENTRE, centre_id="CTR-001")
        self.demo_accounts: List[Dict[str, Any]] = [
            {"label": "Administrator", "username": "admin_1", "password": adm_pw, "role": "admin", "mfa_required": True},
            {"label": "Examination Controller (Auditor)", "username": "auditor_1", "password": aud_pw, "role": "auditor", "mfa_required": False},
            {"label": "Question Setter", "username": "setter_1", "password": set_pw, "role": "setter", "mfa_required": False},
            {"label": "Centre Administrator (CTR-001)", "username": "centre_1", "password": ctr_pw, "role": "centre", "mfa_required": False},
        ]

        self.trustee_ids: List[str] = []
        self.trustee_approval_codes: Dict[str, str] = {}
        saved_code_hashes = self.workflow_db.get_config("trustee_code_hashes")
        self.trustee_code_hashes: Dict[str, str] = (
            dict(saved_code_hashes) if isinstance(saved_code_hashes, dict) and len(saved_code_hashes) == 5 else {}
        )
        for idx in range(1, 6):
            uid = f"u-tr-{idx}"
            uname = f"trustee_{idx}"
            sec = TOTPVerifier.generate_secret()
            self.totp_secrets[uname] = sec
            self.trustee_ids.append(uid)
            env_code = os.environ.get(f"GP_TRUSTEE_CODE_{idx}", "").strip().upper()
            if env_code:
                self.trustee_approval_codes[uid] = env_code
                self.trustee_code_hashes[uid] = hashlib.sha256(env_code.encode("utf-8")).hexdigest()
            elif uid not in self.trustee_code_hashes or os.environ.get("GP_DEV_BYPASS_LOGIN") == "1":
                raw_code = f"TR{idx}-{secrets.token_hex(3).upper()}"
                self.trustee_approval_codes[uid] = raw_code
                self.trustee_code_hashes[uid] = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            tr_pw = f"TrusteePass!{idx}0"
            self.gz.platform.auth.register_user(uid, uname, tr_pw, Role.TRUSTEE, mfa_secret=sec)
            self.demo_accounts.append(
                {"label": f"Trustee {idx}", "username": uname, "password": tr_pw, "role": "trustee", "mfa_required": True}
            )
            if not kms_loaded or f"k-tr-{idx}" not in self.gz.platform.kms._signing_keys:
                self.gz.platform.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")
        if self.trustee_approval_codes:
            self.workflow_db.set_config("trustee_code_hashes", self.trustee_code_hashes)
        if not kms_loaded:
            self.workflow_db.save_kms_state(self.gz.platform.kms)

        self.pcr_clean = hashlib.sha256(b"ghostpaper-clean-boot-v1").hexdigest()
        self.gz.platform.device_registry.register_device(
            "DEV-CTR-001", "CTR-001", self.pcr_clean,
            SimulatedTPM2Provider(), SimulatedSecureBootVerifier(self.pcr_clean, True), SimulatedTEEAttestationProvider(True),
        )
        self.gz.platform.device_registry.register_device(
            "DEV-BAD-TEE", "CTR-001", self.pcr_clean,
            SimulatedTPM2Provider(), SimulatedSecureBootVerifier(self.pcr_clean, True), SimulatedTEEAttestationProvider(False),
        )

        # Runtime state for generated papers, bundles, and forensic reports
        self.generated_papers: Dict[str, Any] = {}
        self.last_fairness_reports: Dict[str, Any] = {}
        self.provisioned_bundles: Dict[str, Any] = {}
        self.forensic_reports: List[Dict[str, Any]] = []
        self.threshold_shares: Dict[str, List[Any]] = {}
        saved_rel = self.workflow_db.get_config("release_time_iso")
        self.release_time = (
            datetime.fromisoformat(saved_rel)
            if isinstance(saved_rel, str) and saved_rel
            else datetime.now(timezone.utc) - timedelta(seconds=5)
        )

        # Persistent End-to-End Examination Workflow
        self.split_vault = SplitQuestionVault(self.gz.platform.kms, version="v1", db=self.workflow_db)
        self.seed_ceremony = TrusteeSeedCeremony(self.gz.platform.auth.access_controller, self.gz.platform.gateway)
        saved_ceremony = self.workflow_db.load_ceremony()
        if saved_ceremony is not None:
            self.seed_ceremony.load_state_dict(saved_ceremony)
        self.balanced_generator = BalancedPaperGenerator()
        self.paper_batches: Dict[str, Dict[str, Any]] = {}
        self.balanced_papers: Dict[str, Any] = {}
        self.balanced_perms: Dict[str, Any] = {}
        self.balanced_report: Optional[Any] = None
        self.merkle_tree: Optional[MerkleCommitmentTree] = None
        self._seen_approval_nonces: set[str] = set()
        self._restore_paper_batches_from_db()
        self._restore_trustee_approvals_from_db()

        self.approval_gate = PaperApprovalGate(
            self.gz.platform.auth.access_controller, self.gz.platform.kms, self.gz.platform.gateway
        )
        self.dispatch_service = CentreDispatchService(
            self.gz.platform.kms, self.gz.platform.auth.access_controller, self.gz.platform.command, db=self.workflow_db
        )
        self.centre_server = ExamCentreServerService(
            self.dispatch_service, self.gz.platform.kms, "k-gen", self.gz.platform.command, db=self.workflow_db
        )
        self.student_cbt = StudentCBTSessionService(
            self.centre_server, self.gz.platform.command, db=self.workflow_db
        )
        self.red_team = RedTeamSimulatorService(
            self.dispatch_service, self.centre_server, self.gz.platform.command
        )
        self.leak_intel = LeakIntelligenceService()
        self._live_cond = threading.Condition()
        self._shutting_down = False
        self.crypto_bridge = NodeCryptoBridge()
        self.security_suite_cond = threading.Condition()
        self.security_suite_events: List[Dict[str, Any]] = []
        self.paper_tracker = PaperTrackerService(
            self.workflow_db,
            self.gz.platform.command,
            self.gz.platform.kms,
            publish_live_fn=self.publish_live_event,
        )

        # Seed initial central event so GHOST COMMAND has live audit state on startup
        self.gz.platform.command.ingest_event(
            event_id="boot-init-1",
            source_module="M9_FORENSICS" if False else "M1_NETWORK",
            category="SYSTEM",
            severity=IncidentSeverity.LOW,
            action="gateway_initialized",
            result="ALLOW",
            correlation_id="boot-001",
            actor_id="system",
            metadata={"mode": "local_api_bridge", "hardware_simulation": True},
        )
        self.gz.platform.audit_store.create_checkpoint()

        if os.environ.get("GP_DEV_BYPASS_LOGIN") == "1":
            try:
                existing_alerts = self.paper_tracker.get_overview(limit=200).get("alerts", [])
                has_demo_centres = any(a.get("centre_id") in ("CTR-002", "CTR-003", "CTR-014", "CTR-042") for a in existing_alerts)
                if not has_demo_centres:
                    from crypto_security import generate_ed25519_keypair
                    for d_cid in ("CTR-001", "CTR-002", "CTR-003", "CTR-014", "CTR-042"):
                        if not self.workflow_db.get_paper_tracker_agent(d_cid):
                            _, pub_pem = generate_ed25519_keypair()
                            self.paper_tracker.register_agent(d_cid, f"DEV-{d_cid}", pub_pem.decode("utf-8"))
                    seed_events = [
                        ("CTR-001", "AUTHORISED_ACCESS", "PAPER_ACCESS", "INFO", "ALLOWED", "A", "GP-2026-A-001", "DEV-CTR-001", {"detail": "Paper A verified & decrypted in RAM", "operator": "centre_1"}),
                        ("CTR-014", "EARLY_DECRYPTION_ATTEMPT", "PAPER_ACCESS", "HIGH", "BLOCKED", "A", "GP-2026-A-014", "DEV-CTR-014", {"detail": "Time-Lock blocked early unlock (423 Locked)", "window": "Pre-Exam"}),
                        ("CTR-042", "PACKAGE_TAMPER_DETECTED", "PAPER_INTEGRITY", "CRITICAL", "BLOCKED", "A", "GP-2026-A-042", "DEV-CTR-042", {"detail": "AES-256-GCM auth tag mismatch on Port 8443 shard", "port": 8443}),
                        ("CTR-003", "UNREGISTERED_DEVICE_ACCESS", "DEVICE_TIME", "CRITICAL", "BLOCKED", "A", "GP-2026-A-003", "DEV-ROGUE-99", {"detail": "Unregistered workstation rejected by attestation", "pcr": "mismatch"}),
                        ("CTR-002", "USB_DEVICE_CONNECTED", "PAPER_ACCESS", "HIGH", "BLOCKED", "A", "GP-2026-A-002", "DEV-CTR-002", {"detail": "External USB storage blocked during exam window", "port": "USB-3"}),
                        ("CTR-001", "DEVTOOLS_OPENED", "PAPER_ACCESS", "MEDIUM", "WARN", "B", "GP-2026-B-001", "SEAT-014", {"detail": "Student kiosk DevTools attempt intercepted", "seat": "SEAT-014"}),
                    ]
                    for cid_s, ev_t, cat_s, sev_s, act_s, var_s, pid_s, dev_s, evd_s in seed_events:
                        self.paper_tracker.record_backend_event(
                            centre_id=cid_s,
                            event_type=ev_t,
                            category=cat_s,
                            severity=sev_s,
                            action_taken=act_s,
                            exam_id="EXAM-2026-MAIN",
                            paper_variant=var_s,
                            paper_id=pid_s,
                            device_id=dev_s,
                            evidence=evd_s,
                            source_module="M5_HARDWARE",
                        )
            except Exception:
                pass
            try:
                if not self.gz.platform.command._correlator.list_incidents():
                    cmd_seed = [
                        ("cmd-seed-1", "M5_HARDWARE", "CENTRE_SECURITY", IncidentSeverity.HIGH, "device_identity_change", "BLOCK", "CTR-014", "op-ctr-014", "CTR-014"),
                        ("cmd-seed-2", "M5_HARDWARE", "CENTRE_SECURITY", IncidentSeverity.HIGH, "invalid_release_authorisation", "BLOCK", "CTR-014", "op-ctr-014", "CTR-014"),
                        ("cmd-seed-3", "M5_HARDWARE", "CENTRE_SECURITY", IncidentSeverity.CRITICAL, "replay_attempt", "BLOCK", "CTR-014", "op-ctr-014", "CTR-014"),
                        ("cmd-seed-4", "M1_NETWORK", "NETWORK_WAF", IncidentSeverity.HIGH, "port_443_sniff_attempt", "BLOCK", "CTR-042", "probe-443", "CTR-042"),
                        ("cmd-seed-5", "M1_NETWORK", "NETWORK_WAF", IncidentSeverity.HIGH, "timelock_bypass_probe", "BLOCK", "CTR-042", "probe-443", "CTR-042"),
                        ("cmd-seed-6", "M4_KMS", "KEY_SECURITY", IncidentSeverity.HIGH, "gcm_tag_mismatch", "BLOCK", "CTR-042", "probe-443", "CTR-042"),
                        ("cmd-seed-7", "M2_AUTH", "TRUSTEE_QUORUM", IncidentSeverity.HIGH, "approval_failure", "BLOCK", "BATCH-A", "u-tr-probe", "GLOBAL"),
                        ("cmd-seed-8", "M2_AUTH", "TRUSTEE_QUORUM", IncidentSeverity.HIGH, "duplicate_trustee_approval", "BLOCK", "BATCH-A", "u-tr-probe", "GLOBAL"),
                    ]
                    for eid, mod, cat, sev, act, res, corr, actor, cid_c in cmd_seed:
                        self.gz.platform.command.ingest_event(
                            event_id=eid,
                            source_module=mod,
                            category=cat,
                            severity=sev,
                            action=act,
                            result=res,
                            correlation_id=corr,
                            actor_id=actor,
                            centre_id=cid_c,
                            metadata={"seeded_demo": True},
                        )
            except Exception:
                pass

    def publish_live_event(
        self,
        event_type: str,
        module: str,
        summary: str,
        *,
        event_id: Optional[str] = None,
        centre_id: str = "",
        paper_variant: str = "",
        payload: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Persist a sanitised Command Center live event and notify SSE subscribers."""
        blocked_keys = {
            "question_text", "options", "option_a", "option_b", "option_c", "option_d",
            "correct_answer", "correct_option", "explanation", "password", "password_hash",
            "access_token", "refresh_token", "private_key", "secret", "secret_hex", "share",
            "dek", "kek", "hmac_key_b64", "key_material",
        }
        safe_payload: Dict[str, Any] = {}
        for k, v in (payload or {}).items():
            if str(k).lower() in blocked_keys:
                continue
            safe_payload[k] = v
        eid = event_id or f"{event_type}-{time.time_ns()}"
        rec = self.workflow_db.append_live_event(
            event_id=eid,
            event_type=event_type,
            module=module,
            summary=summary,
            centre_id=centre_id,
            paper_variant=paper_variant,
            payload=safe_payload,
        )
        with self._live_cond:
            self._live_cond.notify_all()
        return rec

    def verify_trustee_approval_code(self, raw_code: str) -> str:
        cleaned = str(raw_code or "").strip().upper()
        if not cleaned:
            raise AuthorizationError("Trustee approval code is required")
        candidate_hash = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
        matched_uid = ""
        for uid, expected_hash in self.trustee_code_hashes.items():
            if hmac.compare_digest(candidate_hash, str(expected_hash)):
                matched_uid = uid
        if not matched_uid:
            raise AuthorizationError("Invalid trustee approval code")
        return matched_uid

    def invalidate_variant_approvals(self, variant: str) -> None:
        old_scope = self.get_variant_scope(variant)
        if not old_scope:
            return
        with self.gz.platform.auth_store._lock:
            self.gz.platform.auth_store._release_states.pop(old_scope, None)
        self.gz.platform.trustee_crypto._signed_approvals.pop(old_scope, None)
        self.workflow_db.clear_trustee_approvals(f"paper:{old_scope}")
        self.gz.platform.command.ingest_event(
            event_id=f"tr-inv-{variant}-{time.time_ns()}",
            source_module="M2_AUTH",
            category="TRUSTEE_QUORUM",
            severity=IncidentSeverity.MEDIUM,
            action="previous_approvals_invalidated",
            result="ALLOW",
            correlation_id=old_scope,
            actor_id="system",
            paper_id=old_scope,
            metadata={"variant": variant, "invalidated_scope": old_scope},
        )

    def get_variant_scope(self, variant: str) -> str:
        if variant in self.paper_batches:
            root_hex = self.paper_batches[variant]["merkle_tree"].root_hex
            return f"BATCH-{variant}-{root_hex[:16]}"
        if variant == "A" and self.seed_ceremony.get_status().locked:
            return "PREAUTH-BATCH-A"
        return ""

    def get_variant_quorum(self, variant: str) -> Dict[str, Any]:
        scope = self.get_variant_scope(variant)
        if not scope:
            return {
                "variant": variant,
                "scope_key": "",
                "required": 3,
                "current": 0,
                "remaining": 3,
                "quorum_met": False,
                "ready_for_approval": False,
            }
        rel = self.gz.platform.auth_store.get_release_state(scope)
        approved_ids = set(rel.approvals.keys()) if rel else set()
        signed_recs = self.gz.platform.trustee_crypto._signed_approvals.get(scope, [])
        valid_trustees: set[str] = set()
        for rec in signed_recs:
            if rec.trustee_id in approved_ids and self.gz.platform.trustee_crypto.verify_approval_record(rec):
                valid_trustees.add(rec.trustee_id)
        cnt = len(valid_trustees)
        return {
            "variant": variant,
            "scope_key": scope,
            "required": 3,
            "current": cnt,
            "remaining": max(0, 3 - cnt),
            "quorum_met": cnt >= 3,
            "ready_for_approval": True,
        }

    def get_current_batch_scope(self) -> str:
        a = self.get_variant_scope("A")
        b = self.get_variant_scope("B")
        return f"{a}+{b}" if (a and b) else ""

    def get_paper_a_policy(self) -> Dict[str, Any]:
        window_hours = 4
        now = datetime.now(timezone.utc)
        release_utc = self.release_time if self.release_time.tzinfo else self.release_time.replace(tzinfo=timezone.utc)
        seconds_until_exam = (release_utc - now).total_seconds()
        same_exam_day = release_utc.date() == now.date()
        within_exam_window = same_exam_day and (seconds_until_exam <= window_hours * 3600)
        generated = "A" in self.paper_batches
        blocked_reason = ""
        if generated:
            blocked_reason = "Paper A has already been generated; duplicate Paper A generation is blocked."
        elif not within_exam_window:
            blocked_reason = (
                f"Paper A can only be generated on examination day within {window_hours}h of the scheduled "
                f"examination ({release_utc.isoformat()}). Generate Paper B in advance instead."
            )
        return {
            "generated": generated,
            "release_time_iso": release_utc.isoformat(),
            "same_exam_day": same_exam_day,
            "within_exam_window": within_exam_window,
            "window_hours": window_hours,
            "seconds_until_exam": int(seconds_until_exam),
            "can_generate_on_exam_day": (not generated) and within_exam_window,
            "blocked_reason": blocked_reason,
        }

    def get_batch_dispatch_quorum(self) -> Dict[str, Any]:
        qa = self.get_variant_quorum("A")
        qb = self.get_variant_quorum("B")
        ready = qa["ready_for_approval"] and qb["ready_for_approval"]
        met = qa["quorum_met"] and qb["quorum_met"]
        return {
            "scope_key": self.get_current_batch_scope(),
            "required": 3,
            "current": min(qa["current"], qb["current"]),
            "remaining": max(qa["remaining"], qb["remaining"]),
            "quorum_met": met,
            "ready_for_approval": ready,
            "paper_a": qa,
            "paper_b": qb,
        }

    def get_emergency_state(self) -> Dict[str, Any]:
        default_state = {
            "active_variant": "A",
            "paper_a_status": "ACTIVE",
            "paper_a_failure_reason": "",
            "paper_a_failed_by": "",
            "paper_a_failed_at": "",
            "replacement_request_id": "",
            "replacement_requested_by": "",
            "replacement_requested_at": "",
            "paper_b_status": "STANDBY",
            "paper_b_authorised_by": "",
            "paper_b_authorised_at": "",
            "paper_b_released_at": "",
            "used_activation_ids": [],
        }
        saved = self.workflow_db.get_config("emergency_state")
        if isinstance(saved, dict):
            return {**default_state, **saved}
        return default_state

    def save_emergency_state(self, state: Dict[str, Any]) -> None:
        self.workflow_db.set_config("emergency_state", state)

    def get_centre_emergency_map(self) -> Dict[str, Dict[str, Any]]:
        saved = self.workflow_db.get_config("centre_emergency_state", {})
        return dict(saved) if isinstance(saved, dict) else {}

    def get_effective_centre_emergency(self, centre_id: str) -> Dict[str, Any]:
        global_em = self.get_emergency_state()
        cmap = self.get_centre_emergency_map()
        local_em = cmap.get(centre_id)
        if isinstance(local_em, dict):
            return {**global_em, **local_em}
        return global_em

    def save_centre_emergency(self, centre_id: str, state: Dict[str, Any]) -> None:
        cmap = self.get_centre_emergency_map()
        cmap[centre_id] = state
        self.workflow_db.set_config("centre_emergency_state", cmap)

    def build_command_lifecycle_timeline(self) -> List[Dict[str, Any]]:
        vs = self.split_vault.get_status()
        qa = self.get_variant_quorum("A")
        qb = self.get_variant_quorum("B")
        em = self.get_emergency_state()
        dispatch_rows = self.workflow_db.load_centre_dispatch_records()
        student_rows = self.workflow_db.load_student_sessions()
        exam_id = self.seed_ceremony.session_id

        timeline: List[Dict[str, Any]] = []
        timeline.append(
            {
                "event_name": "Question Bank Secured",
                "timestamp": vs.upload_timestamp or "",
                "exam_id": exam_id,
                "variant": "VAULT",
                "centre_id": "",
                "status": "SUCCESS" if vs.verification_status == "VERIFIED" else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": "Paper A Generated",
                "timestamp": self.paper_batches["A"]["created_at"] if "A" in self.paper_batches else "",
                "exam_id": exam_id,
                "variant": "A",
                "centre_id": "",
                "status": "SUCCESS" if "A" in self.paper_batches else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": "Paper B Generated",
                "timestamp": self.paper_batches["B"]["created_at"] if "B" in self.paper_batches else "",
                "exam_id": exam_id,
                "variant": "B",
                "centre_id": "",
                "status": "SUCCESS" if "B" in self.paper_batches else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": f"Trustee Quorum Paper A ({qa['current']}/3)",
                "timestamp": "",
                "exam_id": exam_id,
                "variant": "A",
                "centre_id": "",
                "status": "SUCCESS" if qa["quorum_met"] else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": f"Trustee Quorum Paper B ({qb['current']}/3)",
                "timestamp": "",
                "exam_id": exam_id,
                "variant": "B",
                "centre_id": "",
                "status": "SUCCESS" if qb["quorum_met"] else "PENDING",
            }
        )
        acked = [r for r in dispatch_rows if r["ack_status"] == "ACKNOWLEDGED"]
        verified = [r for r in dispatch_rows if r["merkle_verified"] and r["encryption_verified"]]
        released = [r for r in dispatch_rows if r["release_authorized"]]
        timeline.append(
            {
                "event_name": f"Papers Dispatched & Received ({len(acked)}/{len(dispatch_rows)})",
                "timestamp": acked[0]["ack_timestamp"] if acked else "",
                "exam_id": exam_id,
                "variant": "A+B",
                "centre_id": f"{len(dispatch_rows)} centres" if dispatch_rows else "",
                "status": "SUCCESS" if dispatch_rows and len(acked) == len(dispatch_rows) else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": f"Centre Integrity Verified ({len(verified)}/{len(dispatch_rows)})",
                "timestamp": verified[0]["last_verified_timestamp"] if verified else "",
                "exam_id": exam_id,
                "variant": "A+B",
                "centre_id": verified[0]["centre_id"] if verified else "",
                "status": "SUCCESS" if verified else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": f"Release Authorised & Unlocked ({len(released)} centres)",
                "timestamp": "",
                "exam_id": exam_id,
                "variant": em["active_variant"],
                "centre_id": released[0]["centre_id"] if released else "",
                "status": "SUCCESS" if released else "PENDING",
            }
        )
        active_stu = [s for s in student_rows if not s["terminated"]]
        done_stu = [s for s in student_rows if s["terminated"]]
        timeline.append(
            {
                "event_name": f"Student Sessions Started ({len(student_rows)} total, {len(active_stu)} active)",
                "timestamp": student_rows[0]["started_at"] if student_rows else "",
                "exam_id": exam_id,
                "variant": em["active_variant"],
                "centre_id": student_rows[0]["centre_id"] if student_rows else "",
                "status": "SUCCESS" if student_rows else "PENDING",
            }
        )
        timeline.append(
            {
                "event_name": f"Examinations Completed ({len(done_stu)} sessions)",
                "timestamp": "",
                "exam_id": exam_id,
                "variant": em["active_variant"],
                "centre_id": done_stu[0]["centre_id"] if done_stu else "",
                "status": "SUCCESS" if done_stu else "PENDING",
            }
        )
        return timeline

    def _restore_trustee_approvals_from_db(self) -> None:
        rows = self.workflow_db.load_trustee_approvals()
        for r in rows:
            pid = r["paper_id"]
            if self.gz.platform.auth_store.get_release_state(pid) is None:
                self.gz.platform.auth_store.set_release_state(PaperReleaseState(pid, self.release_time))
            rel = self.gz.platform.auth_store.get_release_state(pid)
            if rel is not None and r["trustee_id"] not in rel.approvals:
                rel.approvals[r["trustee_id"]] = datetime.fromisoformat(r["created_at"])
            key_ver = r["merkle_root"]  # stored key_version when scope is paper:
            try:
                key_ver = self.gz.platform.kms.get_signing_key_version(r["key_id"])
            except Exception:
                pass
            rec = SignedTrusteeApproval(
                paper_id=pid,
                trustee_id=r["trustee_id"],
                key_id=r["key_id"],
                key_version=key_ver,
                approved_at_iso=r["created_at"],
                signature_b64=r["signature_b64"],
            )
            self.gz.platform.trustee_crypto._signed_approvals.setdefault(pid, []).append(rec)

    def _restore_paper_batches_from_db(self) -> None:
        loaded = self.workflow_db.load_paper_batches()
        for variant, b in loaded.items():
            papers = [
                BalancedCentrePaper(
                    centre_id=p["centre_id"],
                    paper_id=p["paper_id"],
                    session_id=p["session_id"],
                    policy_version=p["policy_version"],
                    question_ids=tuple(p["question_ids"]),
                    total_marks=int(p["total_marks"]),
                    average_difficulty=float(p["average_difficulty"]),
                    topic_counts=dict(p["topic_counts"]),
                    setter_counts=dict(p["setter_counts"]),
                    difficulty_counts=dict(p["difficulty_counts"]),
                    option_perm_commitments=dict(p["option_perm_commitments"]),
                )
                for p in b["papers"]
            ]
            if not papers:
                continue
            tree = MerkleCommitmentTree(papers)
            tree.root_signature_b64 = b["merkle_signature_b64"]
            perms = {p["centre_id"]: {qid: tuple(perm) for qid, perm in p["perms"].items()} for p in b["papers"]}
            rep_d = b["report"]
            rep = BatchGenerationReport(
                centre_count=int(rep_d["centre_count"]),
                unique_paper_count=int(rep_d["unique_paper_count"]),
                min_pairwise_overlap=int(rep_d["min_pairwise_overlap"]),
                avg_pairwise_overlap=float(rep_d["avg_pairwise_overlap"]),
                max_pairwise_overlap=int(rep_d["max_pairwise_overlap"]),
                average_difficulty=float(rep_d["average_difficulty"]),
                locked=bool(rep_d["locked"]),
            )
            self.paper_batches[variant] = {
                "papers_by_centre": {gp.centre_id: gp for gp in papers},
                "perms": perms,
                "report": rep,
                "merkle_tree": tree,
                "created_at": b["created_at"],
            }
            if variant == "A" or not self.balanced_papers:
                self.balanced_papers = self.paper_batches[variant]["papers_by_centre"]
                self.balanced_perms = perms
                self.balanced_report = rep
                self.merkle_tree = tree
                if b["locked"]:
                    self.balanced_generator.locked = True

    def build_10_stage_status(self) -> List[Dict[str, Any]]:
        vs = self.split_vault.get_status()
        cer = self.seed_ceremony.get_status()
        dispatch_rows = self.workflow_db.load_centre_dispatch_records()
        student_rows = self.workflow_db.load_student_sessions()
        has_a = "A" in self.paper_batches
        has_b = "B" in self.paper_batches
        acked_count = sum(1 for r in dispatch_rows if r["ack_status"] == "ACKNOWLEDGED")
        verified_count = sum(1 for r in dispatch_rows if r["merkle_verified"] and r["encryption_verified"])
        released_count = sum(1 for r in dispatch_rows if r["release_authorized"])

        return [
            {"step": 1, "key": "csv_uploaded", "label": "CSV Uploaded", "status": "COMPLETED" if vs.vaulted else "PENDING", "detail": vs.source_filename or "Awaiting CSV"},
            {"step": 2, "key": "bank_validated", "label": "Question Bank Validated", "status": "COMPLETED" if vs.vaulted and vs.accepted_count > 0 else "PENDING", "detail": f"{vs.accepted_count} accepted / {vs.rejected_count} rejected"},
            {"step": 3, "key": "bank_encrypted", "label": "Question Bank Encrypted & Protected", "status": "COMPLETED" if vs.verification_status == "VERIFIED" else "PENDING", "detail": vs.status_banner or vs.encryption_status},
            {"step": 4, "key": "paper_a_generated", "label": "Paper A Generated", "status": "COMPLETED" if has_a else "PENDING", "detail": f"{len(self.paper_batches['A']['papers_by_centre'])} centres" if has_a else "Not generated"},
            {"step": 5, "key": "paper_b_generated", "label": "Paper B Generated", "status": "COMPLETED" if has_b else "PENDING", "detail": f"{len(self.paper_batches['B']['papers_by_centre'])} centres" if has_b else "Not generated"},
            {"step": 6, "key": "trustee_approved", "label": "Trustee Approval Completed", "status": "COMPLETED" if cer.locked and cer.reveal_count >= 3 else ("IN_PROGRESS" if cer.commit_count > 0 else "PENDING"), "detail": f"{cer.reveal_count}/5 distinct trustees ({'Locked' if cer.locked else 'Open'})"},
            {"step": 7, "key": "dispatch_started", "label": "Centre Dispatch Started", "status": "COMPLETED" if dispatch_rows else "PENDING", "detail": f"{len(dispatch_rows)} centres dispatched" if dispatch_rows else "Not dispatched"},
            {"step": 8, "key": "centre_acked", "label": "Centre Acknowledgement Received", "status": "COMPLETED" if dispatch_rows and acked_count == len(dispatch_rows) else "PENDING", "detail": f"{acked_count}/{len(dispatch_rows)} acknowledged" if dispatch_rows else "0 acknowledged"},
            {"step": 9, "key": "centre_verified", "label": "Centre Integrity Verification Completed", "status": "COMPLETED" if verified_count > 0 else "PENDING", "detail": f"{verified_count} centres verified" if dispatch_rows else "Pending dispatch"},
            {"step": 10, "key": "student_released", "label": "Student Release Completed", "status": "COMPLETED" if (released_count > 0 or len(student_rows) > 0) else "PENDING", "detail": f"{released_count} centres released, {len(student_rows)} CBT sessions"},
        ]

    def publish_security_event(self, event_type: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ev = {
            "id": f"sec-{time.time_ns()}",
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload or {},
        }
        with self.security_suite_cond:
            self.security_suite_events.append(ev)
            if len(self.security_suite_events) > 100:
                self.security_suite_events = self.security_suite_events[-100:]
            self.security_suite_cond.notify_all()
        return ev

    def close(self) -> None:
        self.crypto_bridge.close()
        self.workflow_db.close()
        self.gz.close()
        if self._tmpdir is not None:
            self._tmpdir.cleanup()


def _extract_bearer(headers: Dict[str, str]) -> str:
    auth = headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise AuthenticationError("Missing Bearer token")
    return auth[7:].strip()


_DEFAULT_ALLOWED_ORIGINS = frozenset({"http://127.0.0.1:5173", "http://localhost:5173"})


def make_api_handler(runtime: GhostPaperAPIRuntime):
    class GhostPaperHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _cors_origin(self) -> Optional[str]:
            env_origin = os.environ.get("GP_CORS_ORIGIN", "").strip()
            allowed = {env_origin} if env_origin else _DEFAULT_ALLOWED_ORIGINS
            req_origin = self.headers.get("Origin", "").strip()
            if req_origin in allowed:
                return req_origin
            return None

        def _send_json(self, status: int, body: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
            payload = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            cors_origin = self._cors_origin()
            if cors_origin:
                self.send_header("Access-Control-Allow-Origin", cors_origin)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def do_OPTIONS(self) -> None:
            self._send_json(204, {})

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_TRACE(self) -> None:
            self._dispatch("TRACE")

        def _dispatch(self, method: str) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            headers = {k.lower(): v for k, v in self.headers.items()}
            try:
                content_len = int(headers.get("content-length", "0") or "0")
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return
            if content_len < 0:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return
            max_bytes = (
                15 * 1024 * 1024
                if path in ("/api/v1/workflow/vault/upload", "/api/v1/workflow/vault/validate")
                else runtime.gz.platform.gateway.config.max_body_bytes
            )
            if content_len > max_bytes:
                self._send_json(413, {"error": "Request payload exceeds maximum allowed size"})
                return

            raw_body = self.rfile.read(content_len) if content_len > 0 else b""

            # Route through Module 1 SecurityGateway first
            decision = runtime.gz.platform.gateway.evaluate_request(
                peer_ip=self.client_address[0],
                method=method,
                path=path,
                query_string=parsed.query,
                headers=headers,
                body=b"" if path in ("/api/v1/workflow/vault/upload", "/api/v1/workflow/vault/validate") else raw_body,
            )
            if not decision.allowed:
                if getattr(decision, "event_type", "") in ("brute_force_lockout", "brute_force_triggered"):
                    runtime.paper_tracker.record_backend_event(
                        centre_id="GLOBAL",
                        event_type="REPEATED_AUTH_FAILURE",
                        category="ENCRYPTION_KEYS",
                        severity="HIGH",
                        action_taken="BLOCKED",
                        evidence={"client_ip": self.client_address[0], "path": path, "event_type": decision.event_type},
                        source_module="M1_NETWORK",
                    )
                self._send_json(decision.status_code, decision.error_body or {"error": "Blocked"}, decision.headers)
                return

            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except Exception:
                self._send_json(400, {"error": "Invalid JSON body"}, decision.headers)
                return

            try:
                self._handle_route(method, path, qs, headers, body, decision.headers)
            except AuthenticationError as exc:
                self._send_json(401, {"error": str(exc)}, decision.headers)
            except (AuthorizationError, PaperTrackerAuthError) as exc:
                self._send_json(403, {"error": str(exc)}, decision.headers)
            except PaperTrackerReplayError as exc:
                self._send_json(409, {"error": str(exc)}, decision.headers)
            except KeyError:
                self._send_json(404, {"error": "Requested resource not found"}, decision.headers)
            except (
                PaperGenerationError,
                CryptoSecurityError,
                HardwareSecurityError,
                TrustedTimeError,
                ForensicSecurityError,
                SplitVaultError,
                SeedCeremonyError,
                BalancedGenerationError,
                DispatchError,
                ValueError,
            ) as exc:
                self._send_json(400, {"error": str(exc)}, decision.headers)
            except Exception:
                self._send_json(500, {"error": "Internal server error"}, decision.headers)

        def _handle_route(
            self,
            method: str,
            path: str,
            qs: Dict[str, List[str]],
            headers: Dict[str, str],
            body: Dict[str, Any],
            sec_headers: Dict[str, str],
        ) -> None:
            p = runtime.gz.platform
            client_ip = self.client_address[0]

            if method == "GET" and path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "mode": "local_api_bridge",
                        "hardware_simulation": True,
                        "external_waf_active": False,
                        "postgres_rls_active": False,
                        "dev_auto_login": os.environ.get("GP_DEV_BYPASS_LOGIN") == "1",
                    },
                    sec_headers,
                )
                return

            if method == "GET" and path == "/api/v1/auth/demo-credentials":
                if os.environ.get("GP_DEV_BYPASS_LOGIN") != "1":
                    raise AuthorizationError("Demo credentials are disabled outside local development mode")
                accounts_out = []
                for acc in runtime.demo_accounts:
                    uname = acc["username"]
                    sec = runtime.totp_secrets.get(uname, "")
                    totp_now = TOTPVerifier.generate_code(sec) if (acc.get("mfa_required") and sec) else ""
                    accounts_out.append(
                        {
                            "label": acc["label"],
                            "username": uname or None,
                            "password": acc["password"] or None,
                            "role": acc["role"],
                            "mfa_required": bool(acc.get("mfa_required")),
                            "totp_code": totp_now or None,
                            "configured": bool(uname and acc["password"]),
                        }
                    )
                self._send_json(
                    200,
                    {
                        "local_dev_only": True,
                        "warning": "LOCAL DEMO CREDENTIALS ONLY — NOT PRODUCTION CREDENTIALS",
                        "accounts": accounts_out,
                        "student_demo": {
                            "label": "Student CBT Portal (/student)",
                            "centre_id": "CTR-001",
                            "seat_id": "SEAT-01",
                            "student_id": "STU-001",
                        },
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/auth/dev-auto-login":
                if os.environ.get("GP_DEV_BYPASS_LOGIN") != "1":
                    raise AuthorizationError("Dev auto-login is disabled")
                code = TOTPVerifier.generate_code(runtime.totp_secrets["admin_1"])
                tokens = p.auth.login("admin_1", "AdminPass!99", client_ip, mfa_code=code)
                claims, _ = p.auth.authenticate_request(tokens.access_token)
                self._send_json(
                    200,
                    {
                        "session_id": tokens.session_id,
                        "access_token": tokens.access_token,
                        "refresh_token": tokens.refresh_token,
                        "role": tokens.role.value,
                        "mfa_verified": tokens.mfa_verified,
                        "user_id": claims.user_id,
                        "centre_id": claims.centre_id,
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/auth/login":
                uname = str(body.get("username", ""))
                pw = str(body.get("password", ""))
                mfa = body.get("mfa_code")
                if os.environ.get("GP_DEV_BYPASS_LOGIN") == "1":
                    if uname == "admin" and pw == "admin123":
                        uname = "admin_1"
                        pw = "AdminPass!99"
                        mfa = TOTPVerifier.generate_code(runtime.totp_secrets["admin_1"])
                    elif uname == "admin_1" and pw == "AdminPass!99" and not str(mfa or "").strip():
                        mfa = TOTPVerifier.generate_code(runtime.totp_secrets["admin_1"])
                try:
                    tokens = p.auth.login(uname, pw, client_ip, mfa_code=str(mfa) if mfa is not None else None)
                except AuthenticationError as exc:
                    msg = str(exc)
                    if "lock" in msg.lower() or "too many" in msg.lower():
                        runtime.paper_tracker.record_backend_event(
                            centre_id="GLOBAL",
                            event_type="REPEATED_AUTH_FAILURE",
                            category="ENCRYPTION_KEYS",
                            severity="HIGH",
                            action_taken="BLOCKED",
                            evidence={"username": uname, "client_ip": client_ip, "reason": msg},
                            source_module="M2_AUTH",
                        )
                    raise
                claims, _ = p.auth.authenticate_request(tokens.access_token)
                p.command.ingest_event(
                    f"login-{tokens.session_id[:10]}",
                    "M2_AUTH",
                    "AUTH",
                    IncidentSeverity.LOW,
                    "user_login",
                    "ALLOW",
                    f"sess-{tokens.session_id[:10]}",
                    actor_id=claims.user_id,
                    role=claims.role.value,
                )
                self._send_json(
                    200,
                    {
                        "session_id": tokens.session_id,
                        "access_token": tokens.access_token,
                        "refresh_token": tokens.refresh_token,
                        "role": tokens.role.value,
                        "mfa_verified": tokens.mfa_verified,
                        "user_id": claims.user_id,
                        "centre_id": claims.centre_id,
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/auth/refresh":
                rt = str(body.get("refresh_token", ""))
                tokens = p.auth.refresh_session(rt, client_ip)
                self._send_json(
                    200,
                    {
                        "session_id": tokens.session_id,
                        "access_token": tokens.access_token,
                        "refresh_token": tokens.refresh_token,
                        "role": tokens.role.value,
                        "mfa_verified": tokens.mfa_verified,
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/auth/logout":
                tok = _extract_bearer(headers)
                claims, sess = p.auth.authenticate_request(tok)
                p.auth.revoke_session(sess.session_id, client_ip, access_token=tok)
                self._send_json(200, {"revoked": True, "user_id": claims.user_id}, sec_headers)
                return

            # All routes below require authenticated Bearer token
            tok = _extract_bearer(headers)
            claims, sess = p.auth.authenticate_request(tok)

            if method == "GET" and path == "/api/v1/auth/me":
                self._send_json(
                    200,
                    {
                        "user_id": claims.user_id,
                        "role": claims.role.value,
                        "mfa_verified": claims.mfa_verified,
                        "centre_id": claims.centre_id,
                        "session_id": sess.session_id,
                    },
                    sec_headers,
                )
                return

            # Screen 1: COMMAND CENTER (Live Examination Operations)
            if method == "GET" and path == "/api/v1/command/stream":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to subscribe to Command Center stream")
                raw_last = headers.get("last-event-id") or qs.get("last_event_id", ["0"])[0]
                try:
                    cursor_seq = max(0, int(raw_last))
                except ValueError:
                    cursor_seq = 0
                heartbeat_sec = float(qs.get("heartbeat_sec", ["12"])[0])
                heartbeat_sec = max(0.5, min(30.0, heartbeat_sec))

                self.send_response(200)
                for hk, hv in sec_headers.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-transform")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()

                def _write_sse(ev_name: str, data_obj: Dict[str, Any], ev_seq: Optional[int] = None) -> None:
                    lines: List[str] = []
                    if ev_seq is not None:
                        lines.append(f"id: {ev_seq}")
                    lines.append(f"event: {ev_name}")
                    lines.append(f"data: {json.dumps(data_obj)}")
                    raw = ("\n".join(lines) + "\n\n").encode("utf-8")
                    self.wfile.write(raw)
                    self.wfile.flush()

                try:
                    latest_seq = runtime.workflow_db.get_latest_live_seq_id()
                    _write_sse(
                        "connected",
                        {
                            "status": "LIVE",
                            "latest_seq_id": latest_seq,
                            "replay_from_seq_id": cursor_seq,
                            "server_time": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                    while not runtime._shutting_down:
                        missed = runtime.workflow_db.list_live_events_since(after_seq_id=cursor_seq, limit=200)
                        if missed:
                            for ev in missed:
                                _write_sse("live_update", ev, ev_seq=ev["seq_id"])
                                cursor_seq = max(cursor_seq, ev["seq_id"])
                            continue
                        with runtime._live_cond:
                            runtime._live_cond.wait(timeout=heartbeat_sec)
                        if runtime._shutting_down:
                            break
                        pending = runtime.workflow_db.list_live_events_since(after_seq_id=cursor_seq, limit=200)
                        if pending:
                            for ev in pending:
                                _write_sse("live_update", ev, ev_seq=ev["seq_id"])
                                cursor_seq = max(cursor_seq, ev["seq_id"])
                        else:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            if method == "GET" and path == "/api/v1/command/overview":
                events = p.command.query_events(claims, sess)
                incidents = p.command.list_incidents(claims, sess)
                summary = p.command.incident_summary(claims, sess)
                audit_rep = p.command.verify_audit()
                dispatch_rows = runtime.workflow_db.load_centre_dispatch_records()
                student_rows = runtime.workflow_db.load_student_sessions()
                em = runtime.get_emergency_state()
                cmap = runtime.get_centre_emergency_map()
                qa = runtime.get_variant_quorum("A")
                qb = runtime.get_variant_quorum("B")

                total_centres = len(dispatch_rows) if dispatch_rows else (
                    len(runtime.paper_batches["A"]["papers_by_centre"]) if "A" in runtime.paper_batches else 0
                )
                online_centres = sum(1 for r in dispatch_rows if r["mode"] == "ONLINE" and r["ack_status"] in ("ACKNOWLEDGED", "ACKED"))
                offline_centres = sum(1 for r in dispatch_rows if r["mode"] == "OFFLINE")
                verified_centres = sum(1 for r in dispatch_rows if r["merkle_verified"] and r["encryption_verified"])
                active_stu = sum(1 for s in student_rows if not s["terminated"])
                done_stu = sum(1 for s in student_rows if s["terminated"])
                centre_inc_count = sum(1 for c in cmap.values() if c.get("paper_a_status") == "FAILED" and c.get("paper_b_status") != "RELEASED")
                open_incidents = sum(1 for i in incidents if i.status in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING))
                latest_seq_id = runtime.workflow_db.get_latest_live_seq_id()
                recent_live = runtime.workflow_db.list_live_events_since(after_seq_id=max(0, latest_seq_id - 30), limit=30)
                vs = runtime.split_vault.get_status()

                self._send_json(
                    200,
                    {
                        "audit_verification": asdict(audit_rep),
                        "incident_summary": summary,
                        "incidents": [asdict(i) for i in incidents],
                        "events": [asdict(e) for e in events[-50:]],
                        "latest_seq_id": latest_seq_id,
                        "live_events": list(reversed(recent_live)),
                        "operations": {
                            "vault_status": "SECURED" if vs.verification_status == "VERIFIED" else "NOT_UPLOADED",
                            "vault_questions": int(vs.total_questions or 0),
                            "total_centres": total_centres,
                            "online_centres": online_centres,
                            "offline_centres": offline_centres,
                            "verified_centres": verified_centres,
                            "paper_a_status": em["paper_a_status"] if "A" in runtime.paper_batches else "NOT_GENERATED",
                            "paper_b_status": em["paper_b_status"] if "B" in runtime.paper_batches else "NOT_GENERATED",
                            "paper_a_quorum": qa,
                            "paper_b_quorum": qb,
                            "active_student_sessions": active_stu,
                            "completed_student_sessions": done_stu,
                            "active_incidents": open_incidents + centre_inc_count,
                            "transport_simulation": True,
                            "environment_mode": "LOCAL_SIMULATION",
                        },
                        "lifecycle_timeline": runtime.build_command_lifecycle_timeline(),
                        "paper_stats": {
                            "generated_count": len(runtime.generated_papers),
                            "approved_count": sum(1 for gp in runtime.generated_papers.values() if gp.approved),
                            "total_centres": total_centres,
                            "offline_centres": offline_centres,
                        },
                        "gateway_stats": {
                            "recent_gateway_events": len(p.gateway.logger.events),
                            "hardware_simulation": True,
                        },
                    },
                    sec_headers,
                )
                return

            if method == "GET" and path == "/api/v1/command/centres":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view Command Center centres")
                offset = max(0, int(qs.get("offset", ["0"])[0]))
                limit = max(1, min(500, int(qs.get("limit", ["50"])[0])))
                search = qs.get("search", [""])[0].strip().upper()
                flt = qs.get("filter", ["all"])[0].strip().lower()

                dispatch_rows = runtime.workflow_db.load_centre_dispatch_records()
                student_rows = runtime.workflow_db.load_student_sessions()
                cmap = runtime.get_centre_emergency_map()
                global_em = runtime.get_emergency_state()

                stu_by_ctr: Dict[str, Dict[str, int]] = {}
                for s in student_rows:
                    bucket = stu_by_ctr.setdefault(s["centre_id"], {"active": 0, "completed": 0})
                    if s["terminated"]:
                        bucket["completed"] += 1
                    else:
                        bucket["active"] += 1

                enriched = []
                for r in dispatch_rows:
                    cid = r["centre_id"]
                    cem = {**global_em, **cmap[cid]} if cid in cmap else global_em
                    if search and search not in cid.upper() and search not in r["centre_name"].upper():
                        continue
                    if flt == "online" and r["mode"] != "ONLINE":
                        continue
                    if flt == "offline" and r["mode"] != "OFFLINE":
                        continue
                    if flt in ("incident", "incidents") and cem["paper_a_status"] == "ACTIVE":
                        continue
                    if flt == "paper_b" and cem.get("active_variant") != "B" and cem.get("paper_b_status") not in ("REQUESTED", "AUTHORISED", "RELEASED"):
                        continue
                    st_counts = stu_by_ctr.get(cid, {"active": 0, "completed": 0})
                    ram = runtime.centre_server.get_active_ram_session(cid)
                    if r["mode"] == "OFFLINE":
                        conn_status = "OFFLINE (AIR-GAPPED)"
                    elif r["ack_status"] in ("ACKNOWLEDGED", "ACKED"):
                        conn_status = "CONNECTED (LOCAL SIM)"
                    else:
                        conn_status = "UNKNOWN"
                    enriched.append(
                        {
                            "centre_id": cid,
                            "centre_name": r["centre_name"],
                            "connection_status": conn_status,
                            "mode": r["mode"],
                            "paper_a_status": cem["paper_a_status"],
                            "paper_b_status": cem["paper_b_status"],
                            "active_variant": cem["active_variant"],
                            "integrity_verified": bool(r["merkle_verified"] and r["encryption_verified"]),
                            "exam_status": "ACTIVE" if ram else ("RELEASED" if r["release_authorized"] else "LOCKED"),
                            "student_active": st_counts["active"],
                            "student_completed": st_counts["completed"],
                            "active_incident": cem["paper_a_failure_reason"] if cem["paper_a_status"] != "ACTIVE" else "",
                            "replacement_request_id": cem.get("replacement_request_id", ""),
                        }
                    )
                self._send_json(
                    200,
                    {"total": len(enriched), "offset": offset, "limit": limit, "centres": enriched[offset : offset + limit]},
                    sec_headers,
                )
                return

            if method == "GET" and path.startswith("/api/v1/command/centres/") and path.endswith("/timeline"):
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted")
                cid = path.split("/")[-2]
                rec = runtime.workflow_db.load_centre_dispatch_record(cid)
                cem = runtime.get_effective_centre_emergency(cid)
                events = [asdict(e) for e in p.command.query_events(claims, sess) if e.centre_id == cid][-30:]
                stu = [
                    {
                        "exam_session_id": s["exam_session_id"],
                        "seat_id": s["seat_id"],
                        "variant": s["variant"],
                        "started_at": s["started_at"],
                        "terminated": s["terminated"],
                    }
                    for s in runtime.workflow_db.load_student_sessions()
                    if s["centre_id"] == cid
                ]
                self._send_json(
                    200,
                    {
                        "centre_id": cid,
                        "record": (
                            {
                                "centre_id": rec["centre_id"],
                                "centre_name": rec["centre_name"],
                                "mode": rec["mode"],
                                "paper_a_id": rec["paper_a_id"],
                                "paper_b_id": rec["paper_b_id"],
                                "paper_a_fingerprint": rec["paper_a_fingerprint"],
                                "paper_b_fingerprint": rec["paper_b_fingerprint"],
                                "ack_status": rec["ack_status"],
                                "ack_timestamp": rec["ack_timestamp"],
                                "merkle_verified": bool(rec["merkle_verified"]),
                                "last_verified_timestamp": rec["last_verified_timestamp"],
                            }
                            if rec
                            else None
                        ),
                        "emergency_state": cem,
                        "student_sessions": stu,
                        "events": events,
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path.startswith("/api/v1/command/centres/") and path.endswith("/report-incident"):
                if claims.role not in (Role.ADMIN, Role.AUDITOR, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to report centre incident")
                cid = path.split("/")[-2]
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    raise AuthorizationError("IDOR blocked: centre may only report its own incident")
                reason = str(body.get("reason", "")).strip()
                if len(reason) < 3:
                    raise ValueError("Incident reason is required")
                rec = runtime.workflow_db.load_centre_dispatch_record(cid)
                if rec is None:
                    raise DispatchError(f"Centre {cid} has no dispatched papers")
                cem = runtime.get_effective_centre_emergency(cid)
                if cem["paper_a_status"] != "ACTIVE":
                    raise ValueError(f"Paper A already marked {cem['paper_a_status']} at {cid}")
                now_iso = datetime.now(timezone.utc).isoformat()
                req_id = f"ACT-{cid}-{int(time.time())}-{hashlib.sha256(reason.encode()).hexdigest()[:6]}"
                cem.update(
                    {
                        "active_variant": "NONE",
                        "paper_a_status": "FAILED",
                        "paper_a_failure_reason": reason,
                        "paper_a_failed_by": claims.user_id,
                        "paper_a_failed_at": now_iso,
                        "replacement_request_id": req_id,
                        "replacement_requested_by": claims.user_id,
                        "replacement_requested_at": now_iso,
                        "paper_b_status": "REQUESTED",
                    }
                )
                runtime.save_centre_emergency(cid, cem)
                runtime.centre_server.wipe_ram_session(cid, claims.user_id)
                p.command.ingest_event(
                    event_id=f"ctr-inc-{cid}-{time.time_ns()}",
                    source_module="M8_FORENSICS",
                    category="CENTRE_INCIDENT",
                    severity=IncidentSeverity.CRITICAL,
                    action="centre_paper_a_incident_reported",
                    result="BLOCK",
                    correlation_id=req_id,
                    actor_id=claims.user_id,
                    centre_id=cid,
                    paper_id=rec["paper_a_id"],
                    metadata={"reason": reason},
                )
                runtime.publish_live_event(
                    "centre_incident_reported",
                    "CENTRE_MONITORING",
                    f"Paper A marked FAILED at {cid}",
                    centre_id=cid,
                    paper_variant="A",
                    payload={"replacement_request_id": req_id, "reason": reason},
                )
                self._send_json(200, cem, sec_headers)
                return

            if method == "POST" and path.startswith("/api/v1/command/centres/") and path.endswith("/authorise-b"):
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                cid = path.split("/")[-2]
                rec = runtime.workflow_db.load_centre_dispatch_record(cid)
                if rec is None:
                    raise DispatchError(f"Centre {cid} has no dispatched papers")
                cem = runtime.get_effective_centre_emergency(cid)
                if cem["paper_a_status"] != "FAILED":
                    raise AuthorizationError(f"Cannot authorise Paper B while Paper A is {cem['paper_a_status']} at {cid}")
                req_id = str(body.get("activation_request_id", cem.get("replacement_request_id", ""))).strip()
                if not req_id or req_id != cem.get("replacement_request_id") or req_id in cem.get("used_activation_ids", []):
                    raise AuthorizationError("Invalid or replayed Paper B activation request ID")
                qb = runtime.get_variant_quorum("B")
                if not qb["quorum_met"]:
                    raise AuthorizationError(f"Paper B lacks its own 3-of-5 trustee quorum ({qb['current']}/3)")
                payload_doc = {
                    "centre_id": cid,
                    "exam_id": runtime.seed_ceremony.session_id,
                    "paper_b_id": rec["paper_b_id"],
                    "paper_b_fingerprint": rec["paper_b_fingerprint"],
                    "activation_request_id": req_id,
                    "release_time_iso": runtime.release_time.isoformat(),
                }
                payload_bytes = json.dumps(payload_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
                sig = p.kms.sign("k-gen", claims.user_id, "ghostpaper.emergency.b.v1", payload_bytes)
                now_iso = datetime.now(timezone.utc).isoformat()
                cem["paper_b_status"] = "AUTHORISED"
                cem["paper_b_authorised_by"] = claims.user_id
                cem["paper_b_authorised_at"] = now_iso
                cem["activation_payload"] = payload_doc
                cem["activation_signature_b64"] = base64.b64encode(sig).decode("ascii")
                cem["sms_notification_ref"] = f"GHOSTPAPER ACTIVATE B REF:{req_id} CTR:{cid}"
                runtime.save_centre_emergency(cid, cem)
                p.command.ingest_event(
                    event_id=f"ctr-authb-{cid}-{time.time_ns()}",
                    source_module="M2_AUTH",
                    category="EMERGENCY_BACKUP",
                    severity=IncidentSeverity.HIGH,
                    action="centre_paper_b_authorised",
                    result="ALLOW",
                    correlation_id=req_id,
                    actor_id=claims.user_id,
                    centre_id=cid,
                    paper_id=rec["paper_b_id"],
                    metadata={"sms_ref": cem["sms_notification_ref"]},
                )
                runtime.publish_live_event(
                    "paper_b_authorised",
                    "EMERGENCY_PAPER_B",
                    f"Signed Paper B replacement authorised for {cid}",
                    centre_id=cid,
                    paper_variant="B",
                    payload={"activation_request_id": req_id, "sms_notification_ref": cem["sms_notification_ref"]},
                )
                self._send_json(200, cem, sec_headers)
                return

            if method == "POST" and path.startswith("/api/v1/command/centres/") and path.endswith("/activate-b"):
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted")
                cid = path.split("/")[-2]
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    raise AuthorizationError("IDOR blocked: wrong-centre Paper B activation rejected")
                cem = runtime.get_effective_centre_emergency(cid)
                if cem["paper_a_status"] == "ACTIVE" or cem["active_variant"] == "A":
                    raise AuthorizationError("Conflicting release blocked: Paper A is active")
                if cem["paper_b_status"] != "AUTHORISED":
                    raise AuthorizationError("Paper B replacement has not been authorised")
                payload_doc = body.get("activation_payload") or cem.get("activation_payload")
                sig_b64 = str(body.get("activation_signature_b64") or cem.get("activation_signature_b64") or "")
                if not isinstance(payload_doc, dict) or payload_doc.get("centre_id") != cid:
                    raise AuthorizationError("Wrong-centre Paper B activation payload rejected")
                req_id = str(payload_doc.get("activation_request_id", ""))
                if not req_id or req_id in cem.get("used_activation_ids", []):
                    raise AuthorizationError("Replayed Paper B activation request rejected")
                payload_bytes = json.dumps(payload_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
                if not p.kms.verify("k-gen", "ghostpaper.emergency.b.v1", payload_bytes, base64.b64decode(sig_b64)):
                    raise AuthorizationError("Invalid Paper B activation signature rejected")
                if datetime.now(timezone.utc) < runtime.release_time:
                    raise AuthorizationError("Early release blocked: scheduled release time T has not arrived")

                b = runtime.dispatch_service.get_bundle_b(cid)
                if b is None:
                    raise DispatchError(f"No Paper B bundle dispatched for {cid}")
                if b.is_offline:
                    ram = runtime.centre_server.unlock_offline_token(
                        cid, b.offline_token_bytes, claims.user_id, release_time_utc=runtime.release_time, variant="B"
                    )
                else:
                    shards = [(s.share_index, s.share_bytes_b64) for s in b.shamir_shards[:3]]
                    ram = runtime.centre_server.unlock_online_shamir(
                        cid, shards, claims.user_id, release_time_utc=runtime.release_time, variant="B"
                    )
                cem["active_variant"] = "B"
                cem["paper_b_status"] = "RELEASED"
                cem["paper_b_released_at"] = datetime.now(timezone.utc).isoformat()
                cem["used_activation_ids"] = [*cem.get("used_activation_ids", []), req_id]
                runtime.save_centre_emergency(cid, cem)
                p.command.ingest_event(
                    event_id=f"ctr-actb-{cid}-{time.time_ns()}",
                    source_module="M5_HARDWARE",
                    category="EMERGENCY_BACKUP",
                    severity=IncidentSeverity.HIGH,
                    action="centre_paper_b_activated_released",
                    result="ALLOW",
                    correlation_id=req_id,
                    actor_id=claims.user_id,
                    centre_id=cid,
                    paper_id=ram.paper_id,
                )
                runtime.publish_live_event(
                    "paper_b_activated",
                    "EMERGENCY_PAPER_B",
                    f"Paper B activated and released at {cid}",
                    centre_id=cid,
                    paper_variant="B",
                    payload={"paper_id": ram.paper_id},
                )
                self._send_json(200, {"activated": True, "centre_id": cid, "paper_id": ram.paper_id, "emergency_state": cem}, sec_headers)
                return

            if method == "POST" and path.startswith("/api/v1/command/incidents/") and path.endswith("/status"):
                inc_id = path.split("/")[-2]
                new_status = IncidentStatus(str(body.get("status", "ACKNOWLEDGED")))
                notes = str(body.get("notes", ""))
                updated = p.command.update_incident(claims, sess, inc_id, new_status, resolution_notes=notes, assigned_investigator=claims.user_id)
                runtime.publish_live_event(
                    "incident_updated",
                    "SECURITY_INCIDENTS",
                    f"Incident {inc_id} updated to {new_status.value}",
                    payload={"incident_id": inc_id, "status": new_status.value},
                )
                self._send_json(200, asdict(updated), sec_headers)
                return

            # --- PAPER TRACKER (Real-Time Paper Security Monitoring) ---
            if method == "GET" and path == "/api/v1/paper-tracker/overview":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view PAPER TRACKER")
                cid_f = qs.get("centre_id", [""])[0]
                var_f = qs.get("paper_variant", [""])[0]
                sev_f = qs.get("severity", [""])[0]
                since_f = qs.get("since", [""])[0]
                lim_f = max(1, min(500, int(qs.get("limit", ["200"])[0])))
                ov = runtime.paper_tracker.get_overview(
                    centre_id=cid_f,
                    paper_variant=var_f,
                    severity=sev_f,
                    since_iso=since_f,
                    limit=lim_f,
                )
                self._send_json(200, ov, sec_headers)
                return

            if method == "POST" and path == "/api/v1/paper-tracker/agents/register":
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to register Paper Tracker agent")
                cid = str(body.get("centre_id", "")).strip()
                dev_id = str(body.get("device_id", "")).strip()
                pub_pem = str(body.get("public_key_pem", "")).strip()
                if not pub_pem and body.get("public_key_b64"):
                    pub_pem = base64.b64decode(str(body["public_key_b64"])).decode("ascii")
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    raise AuthorizationError("IDOR blocked: centre cannot register agent for another centre")
                if not cid or not dev_id or not pub_pem:
                    raise ValueError("centre_id, device_id, and public_key_pem are required")
                ag = runtime.paper_tracker.register_agent(cid, dev_id, pub_pem)
                self._send_json(200, {"registered": True, "agent": ag}, sec_headers)
                return

            if method == "POST" and path == "/api/v1/paper-tracker/events":
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to submit Paper Tracker events")
                expected_cid = claims.centre_id if claims.role == Role.CENTRE else None
                batch = body.get("events")
                if isinstance(batch, list):
                    accepted = []
                    for ev in batch:
                        accepted.append(runtime.paper_tracker.ingest_signed_centre_event(ev, expected_centre_id=expected_cid))
                    self._send_json(200, {"ingested": len(accepted), "alerts": accepted}, sec_headers)
                    return
                res = runtime.paper_tracker.ingest_signed_centre_event(body, expected_centre_id=expected_cid)
                self._send_json(200, {"ingested": 1, "alert": res}, sec_headers)
                return

            if method == "POST" and path.startswith("/api/v1/paper-tracker/alerts/") and path.endswith("/investigate"):
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to investigate Paper Tracker alerts")
                aid = path.split("/")[-2]
                new_status = str(body.get("investigation_status", "RESOLVED")).upper()
                notes = str(body.get("notes", ""))
                restore_dev = bool(body.get("restore_device", False))
                updated = runtime.paper_tracker.investigate_alert(
                    aid, new_status, notes, claims.user_id, restore_device=restore_dev
                )
                if updated is None:
                    raise KeyError(aid)
                self._send_json(200, updated, sec_headers)
                return

            if method == "GET" and path == "/api/v1/ai-monitor/status":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view AI Monitor")
                pt_ov = runtime.paper_tracker.get_overview(limit=100)
                alerts = pt_ov.get("alerts", [])
                sec_state = runtime.crypto_bridge.call("state")
                dispatch_rows = runtime.workflow_db.load_centre_dispatch_records()
                em_map = runtime.get_centre_emergency_map()
                failed_centres = [cid for cid, emv in em_map.items() if emv.get("paper_a_status") == "FAILED"]

                findings: List[Dict[str, Any]] = []
                # 1. Inspect Security Suite live state
                if sec_state.get("lockdownActive"):
                    findings.append({
                        "id": "ai-lockdown",
                        "severity": "CRITICAL",
                        "process": "Centre Kill-Switch & Lockdown",
                        "centre_id": "CTR-001",
                        "title": "Remote Lockdown Active",
                        "assessment": "AI detected an active centre lockdown; student exam sessions are frozen and RAM keys wiped.",
                        "recommendation": "Verify incident resolution before clearing lockdown.",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })
                if sec_state.get("honeyfile", {}).get("triggered"):
                    findings.append({
                        "id": "ai-honeyfile",
                        "severity": "CRITICAL",
                        "process": "HQ Storage & Honeyfile Trap",
                        "centre_id": "HQ-VAULT",
                        "title": "Honeyfile Tripwire Triggered",
                        "assessment": "Malicious read detected on decoy backup file (exam_paper_master_backup.json).",
                        "recommendation": "Isolate source IP and rotate vault session keys immediately.",
                        "timestamp": sec_state["honeyfile"].get("triggeredAt") or datetime.now(timezone.utc).isoformat(),
                    })
                if sec_state.get("rollingSession", {}).get("revoked"):
                    findings.append({
                        "id": "ai-replay",
                        "severity": "HIGH",
                        "process": "Transit & Rolling 15s Session",
                        "centre_id": "CTR-001",
                        "title": "Session Token Replay / Clone Blocked",
                        "assessment": "Duplicate rolling 15s token reuse detected; both sessions were revoked.",
                        "recommendation": "Re-authenticate legitimate centre operator.",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })
                if sec_state.get("auditVerification") and not sec_state["auditVerification"].get("valid", True):
                    findings.append({
                        "id": "ai-audit-tamper",
                        "severity": "CRITICAL",
                        "process": "Hash-Chained Audit Log",
                        "centre_id": "GLOBAL",
                        "title": "Audit Log Chain Broken",
                        "assessment": f"Cryptographic hash mismatch at block #{sec_state['auditVerification'].get('brokenIndex')}.",
                        "recommendation": "Restore clean audit chain and inspect DB write access.",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })

                # 2. Inspect failed Paper A centres
                for fcid in failed_centres:
                    findings.append({
                        "id": f"ai-fail-{fcid}",
                        "severity": "HIGH",
                        "process": "Centre Paper A Delivery",
                        "centre_id": fcid,
                        "title": f"Paper A Delivery Failed at {fcid}",
                        "assessment": "Primary Paper A delivery failed; AI recommends immediate Paper B fallback.",
                        "recommendation": f"Authorise & activate Paper B for {fcid}.",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })

                # 3. Inspect recent suspicious alerts from Paper Tracker
                _ai_hints = {
                    "PACKAGE_TAMPER_DETECTED": ("Ciphertext / GCM auth tag mismatch indicates packet tampering in transit.", "Quarantine bundle and switch centre to Paper B."),
                    "UNREGISTERED_DEVICE_ACCESS": ("Unregistered hardware workstation attempted exam decryption.", "Keep device blocked and verify physical centre hardware."),
                    "EARLY_DECRYPTION_ATTEMPT": ("Attempted decryption before scheduled exam release time T.", "Enforce Time-Lock and audit operator access."),
                    "SECURITY_SNIFF_PORT_443": ("Single-port packet capture detected on :443; 1-of-3 shard cannot decrypt.", "Monitor perimeter; multi-path confidentiality held."),
                    "USB_DEVICE_CONNECTED": ("External USB storage plugged into exam centre terminal.", "Block USB port and alert invigilator."),
                    "DEVTOOLS_OPENED": ("Browser DevTools opened on student CBT terminal.", "Flag student seat and monitor for copy/leak attempts."),
                    "REPEATED_AUTH_FAILURE": ("Repeated invalid login / MFA attempts indicate possible brute-force probing.", "Rate-limit source IP and verify operator identity."),
                }
                for a in alerts[:20]:
                    sev = str(a.get("severity", "INFO")).upper()
                    if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                        ev_type = str(a.get("event_type", "ANOMALY"))
                        assess, rec = _ai_hints.get(
                            ev_type,
                            (f"Anomalous {ev_type} detected on {a.get('device_id') or 'centre node'}.", "Inspect alert evidence and verify centre integrity."),
                        )
                        findings.append({
                            "id": a.get("alert_id"),
                            "severity": sev,
                            "process": a.get("category", "CENTRE_MONITOR"),
                            "centre_id": a.get("centre_id", "GLOBAL"),
                            "title": ev_type,
                            "assessment": assess,
                            "recommendation": rec,
                            "timestamp": a.get("received_at", ""),
                        })

                crit_cnt = sum(1 for f in findings if f["severity"] == "CRITICAL")
                high_cnt = sum(1 for f in findings if f["severity"] == "HIGH")
                med_cnt = sum(1 for f in findings if f["severity"] == "MEDIUM")
                risk_score = min(100, crit_cnt * 28 + high_cnt * 12 + med_cnt * 5)
                threat_level = (
                    "CRITICAL" if crit_cnt > 0 or risk_score >= 70
                    else "HIGH" if high_cnt > 0 or risk_score >= 40
                    else "ELEVATED" if med_cnt > 0
                    else "NOMINAL"
                )

                mp = sec_state.get("ramStateView", {}).get("paperA", {}).get("multipath", {})
                processes = [
                    {
                        "name": "Black Box & RAM Generation",
                        "status": "CRITICAL" if sec_state.get("honeyfile", {}).get("triggered") else "HEALTHY",
                        "detail": f"Disk writes: {sec_state.get('telemetry', {}).get('diskWritesBytes', 0)} B · RAM: {sec_state.get('telemetry', {}).get('ramStatus', 'IDLE')}",
                    },
                    {
                        "name": "Multi-Path Transit (:443/:8443/:9443)",
                        "status": "ANOMALY" if any(f["title"] == "SECURITY_SNIFF_PORT_443" for f in findings) else "HEALTHY",
                        "detail": f"{sum(1 for c in mp.get('channels', []) if c.get('status') == 'DELIVERED')}/3 channels delivered · Converged: {bool(mp.get('converged'))}",
                    },
                    {
                        "name": "Centre Server & Paper A/B Gate",
                        "status": "ANOMALY" if failed_centres or pt_ov.get("suspended_centre_ids") else "HEALTHY",
                        "detail": f"{len(dispatch_rows)} dispatched · {len(failed_centres)} Paper A failed · {len(pt_ov.get('suspended_centre_ids', []))} suspended",
                    },
                    {
                        "name": "Auth & Session Perimeter",
                        "status": "ANOMALY" if sec_state.get("rollingSession", {}).get("revoked") or any(f["title"] == "REPEATED_AUTH_FAILURE" for f in findings) else "HEALTHY",
                        "detail": f"Rolling 15s token: {'REVOKED' if sec_state.get('rollingSession', {}).get('revoked') else 'ACTIVE'}",
                    },
                    {
                        "name": "Cryptographic Audit Chain",
                        "status": "CRITICAL" if (sec_state.get("auditVerification") and not sec_state["auditVerification"].get("valid", True)) else "HEALTHY",
                        "detail": f"Blocks: {len(sec_state.get('auditChain', []))} · Integrity: {'VALID' if sec_state.get('auditVerification', {}).get('valid', True) else 'BROKEN'}",
                    },
                ]

                self._send_json(
                    200,
                    {
                        "scanner_status": "CONTINUOUS_ACTIVE",
                        "scanned_at": datetime.now(timezone.utc).isoformat(),
                        "risk_score": risk_score,
                        "threat_level": threat_level,
                        "anomalies_count": len(findings),
                        "critical_count": crit_cnt,
                        "processes": processes,
                        "findings": findings[:25],
                    },
                    sec_headers,
                )
                return

            # Screen 2: PAPER VAULT
            if method == "GET" and path == "/api/v1/vault/overview":
                if claims.role not in (Role.ADMIN, Role.SETTER, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view Paper Vault metadata")
                papers_list = [
                    {
                        "paper_id": gp.paper_id,
                        "centre_id": gp.centre_id,
                        "paper_type": gp.paper_type,
                        "version": gp.version,
                        "question_count": len(gp.question_ids),
                        "difficulty_counts": gp.difficulty_counts,
                        "expected_score": gp.expected_score,
                        "fingerprint_sha256": gp.fingerprint_sha256,
                        "approved": gp.approved,
                    }
                    for gp in list(runtime.generated_papers.values())[:25]
                ]
                self._send_json(
                    200,
                    {
                        "question_bank": {
                            "total_questions": len(runtime.pool),
                            "topics": 10,
                            "questions_per_topic": 300,
                            "setters": 40,
                            "questions_per_setter": 75,
                            "plaintext_exposed": False,
                        },
                        "papers": papers_list,
                        "total_generated": len(runtime.generated_papers),
                        "fairness_reports": {k: asdict(v) for k, v in runtime.last_fairness_reports.items()},
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/vault/generate":
                paper_type = str(body.get("paper_type", "PAPER_A"))
                centre_count = int(body.get("centre_count", 500))
                if paper_type not in ("PAPER_A", "PAPER_B"):
                    raise ValueError("paper_type must be PAPER_A or PAPER_B")
                if not (1 <= centre_count <= 500):
                    raise ValueError("centre_count must be between 1 and 500")

                target_centres = runtime.centres_500[:centre_count]
                papers, rep = p.paper_gen.generate_and_bind(
                    claims, sess, runtime.pool, target_centres, runtime.all_qids, "k-gen", paper_type=paper_type
                )
                for gp in papers:
                    runtime.generated_papers[gp.paper_id] = gp
                runtime.last_fairness_reports[paper_type] = rep

                first_pid = papers[0].paper_id
                if p.auth_store.get_release_state(first_pid) is None:
                    p.auth_store.set_release_state(PaperReleaseState(first_pid, runtime.release_time))
                self.gz_record_if_empty(first_pid, papers[0].fingerprint_sha256, papers[0].centre_id)
                p.command.ingest_event(
                    f"gen-{paper_type}-{int(time.time()*1000)}",
                    "M7_GENERATION",
                    "GENERATION",
                    IncidentSeverity.LOW,
                    "papers_generated",
                    "ALLOW",
                    f"gen-{paper_type}",
                    actor_id=claims.user_id,
                    role=claims.role.value,
                    paper_id=first_pid,
                )
                self._send_json(
                    200,
                    {
                        "generated_count": len(papers),
                        "paper_type": paper_type,
                        "sample_paper_id": first_pid,
                        "sample_fingerprint": papers[0].fingerprint_sha256,
                        "fairness_report": asdict(rep),
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/vault/approve":
                pid = str(body.get("paper_id", ""))
                locked = p.paper_gen.approve_paper(claims, sess, pid, "k-gen")
                runtime.generated_papers[pid] = locked
                self._send_json(200, {"paper_id": pid, "approved": locked.approved, "fingerprint_sha256": locked.fingerprint_sha256}, sec_headers)
                return

            # Screen 3: TRUSTEE CONTROL
            if method == "GET" and path == "/api/v1/trustees/dev-codes":
                if os.environ.get("GP_DEV_BYPASS_LOGIN") != "1":
                    raise AuthorizationError("Local dev trustee codes are disabled outside local development mode")
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                items = []
                for idx, uid in enumerate(runtime.trustee_ids, start=1):
                    code = runtime.trustee_approval_codes.get(uid, "")
                    items.append(
                        {
                            "trustee_id": uid,
                            "username": f"trustee_{idx}",
                            "code": code or None,
                            "configured": bool(code),
                            "status": "CONFIGURED" if code else "NOT CONFIGURED",
                            "setup_hint": f"Set GP_TRUSTEE_CODE_{idx} in server environment (or reset workflow_state.db in local dev).",
                        }
                    )
                self._send_json(
                    200,
                    {
                        "local_dev_only": True,
                        "warning": "ADMINISTRATOR-ONLY LOCAL DEVELOPMENT TRUSTEE CODES — NOT FOR PRODUCTION",
                        "trustees": items,
                    },
                    sec_headers,
                )
                return

            if method == "GET" and path == "/api/v1/trustees/status":
                if claims.role not in (Role.ADMIN, Role.TRUSTEE, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view Trustee Control")
                req_pid = qs.get("paper_id", [""])[0]
                req_var = qs.get("variant", ["A"])[0].upper()
                if req_pid == "DISPATCH_BATCH_A" or (not req_pid and req_var == "A"):
                    pid = runtime.get_variant_scope("A") or next(iter(runtime.generated_papers.keys()), "PAPER_A-CTR-001-v1")
                elif req_pid == "DISPATCH_BATCH_B" or (not req_pid and req_var == "B"):
                    pid = runtime.get_variant_scope("B") or "PAPER_B-CTR-001-v1"
                elif req_pid == "DISPATCH_BATCH":
                    pid = runtime.get_variant_scope("A") or next(iter(runtime.generated_papers.keys()), "PAPER_A-CTR-001-v1")
                else:
                    pid = req_pid
                rel = p.auth_store.get_release_state(pid)
                approved_map = {k: v.isoformat() for k, v in rel.approvals.items()} if rel else {}
                signed_map = {
                    rec.trustee_id: rec
                    for rec in p.trustee_crypto._signed_approvals.get(pid, [])
                }
                trustees = []
                valid_count = 0
                for idx, uid in enumerate(runtime.trustee_ids, start=1):
                    rec = signed_map.get(uid)
                    is_approved = uid in approved_map
                    sig_valid = bool(rec and p.trustee_crypto.verify_approval_record(rec))
                    if is_approved and (rec is None or sig_valid):
                        valid_count += 1
                    trustees.append(
                        {
                            "trustee_id": uid,
                            "username": f"trustee_{idx}",
                            "mfa_required": True,
                            "auth_status": "AUTHENTICATED" if (is_approved or claims.user_id == uid) else "PENDING",
                            "approved": is_approved,
                            "approval_status": "APPROVED" if is_approved else "PENDING",
                            "signature_status": (
                                "VERIFIED" if sig_valid else ("SIGNATURE INVALID" if rec is not None else "PENDING")
                            ),
                            "key_id": rec.key_id if rec else f"k-tr-{idx}",
                            "key_version": rec.key_version if rec else "",
                            "approved_at": approved_map.get(uid),
                        }
                    )
                self._send_json(
                    200,
                    {
                        "paper_id": pid,
                        "required_approvals": 3,
                        "total_trustees": 5,
                        "current_approvals": valid_count,
                        "quorum_met": valid_count >= 3,
                        "trustees": trustees,
                        "paper_a_quorum": runtime.get_variant_quorum("A"),
                        "paper_b_quorum": runtime.get_variant_quorum("B"),
                        "ceremony_status": asdict(runtime.seed_ceremony.get_status()),
                        "hq_custodian_key": (
                            (
                                lambda b_hq: (
                                    b_hq.shamir_shards[2].share_bytes_b64
                                    if b_hq and len(b_hq.shamir_shards) >= 3
                                    else ""
                                )
                            )(
                                runtime.dispatch_service.get_bundle_b(qs.get("centre_id", ["CTR-001"])[0])
                                if req_var == "B"
                                else runtime.dispatch_service.get_bundle(qs.get("centre_id", ["CTR-001"])[0])
                            )
                            if claims.role in (Role.ADMIN, Role.TRUSTEE)
                            else ""
                        ),
                        "threshold_simulation_notice": "RESEARCH SIMULATION ONLY: Shamir 3-of-5 splits/reconstructs in server memory.",
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/trustees/approve":
                if claims.role not in (Role.ADMIN, Role.TRUSTEE):
                    raise AuthorizationError("Only MFA-verified admin or trustee may submit trustee approval")
                if claims.role == Role.ADMIN:
                    p.auth.access_controller.authorize_admin_operation(claims, sess)
                raw_pid = str(body.get("paper_id", "")).strip()
                req_var = str(body.get("variant", "A")).strip().upper()
                if raw_pid == "DISPATCH_BATCH_A" or (raw_pid in ("", "DISPATCH_BATCH") and req_var == "A"):
                    pid = runtime.get_variant_scope("A")
                    if not pid:
                        raise ValueError("Generate Paper A before Paper A trustee approval")
                elif raw_pid == "DISPATCH_BATCH_B" or (raw_pid in ("", "DISPATCH_BATCH") and req_var == "B"):
                    pid = runtime.get_variant_scope("B")
                    if not pid:
                        raise ValueError("Generate Paper B before Paper B trustee approval")
                else:
                    pid = raw_pid
                req_nonce = str(body.get("request_nonce", "")).strip()
                if req_nonce:
                    if req_nonce in runtime._seen_approval_nonces:
                        raise AuthorizationError("Replayed trustee approval request nonce rejected")
                    runtime._seen_approval_nonces.add(req_nonce)

                approval_code = body.get("approval_code")
                if approval_code is not None and str(approval_code).strip() != "":
                    try:
                        target_uid = runtime.verify_trustee_approval_code(str(approval_code))
                    except AuthorizationError:
                        p.command.ingest_event(
                            event_id=f"tr-bad-code-{time.time_ns()}",
                            source_module="M2_AUTH",
                            category="TRUSTEE_QUORUM",
                            severity=IncidentSeverity.HIGH,
                            action="invalid_trustee_approval_code",
                            result="BLOCK",
                            correlation_id=pid,
                            actor_id=claims.user_id,
                            paper_id=pid,
                        )
                        raise
                    if claims.role == Role.TRUSTEE and claims.user_id != target_uid:
                        raise AuthorizationError("Approval code does not match authenticated trustee")
                    if claims.role == Role.ADMIN:
                        now_ts = time.time()
                        signing_claims = TokenClaims(
                            jti=f"code-{time.time_ns()}",
                            session_id=sess.session_id,
                            user_id=target_uid,
                            role=Role.TRUSTEE,
                            token_type="access",
                            mfa_verified=True,
                            issued_at=now_ts,
                            expires_at=now_ts + 300,
                        )
                        signing_session = SessionRecord(
                            session_id=sess.session_id,
                            user_id=target_uid,
                            role=Role.TRUSTEE,
                            mfa_verified=True,
                            created_at=now_ts,
                            expires_at=now_ts + 300,
                            refresh_expires_at=now_ts + 600,
                        )
                    else:
                        signing_claims, signing_session = claims, sess
                else:
                    if claims.role != Role.TRUSTEE:
                        raise AuthorizationError("Trustee approval code is required")
                    target_uid = claims.user_id
                    signing_claims, signing_session = claims, sess

                if p.auth_store.get_release_state(pid) is None:
                    p.auth_store.set_release_state(PaperReleaseState(pid, runtime.release_time))
                key_idx = target_uid.split("-")[-1]
                key_id = f"k-tr-{key_idx}"
                rec = p.trustee_crypto.sign_and_record_approval(signing_claims, signing_session, pid, key_id)
                runtime.workflow_db.save_trustee_approval(
                    {
                        "scope_key": f"paper:{pid}",
                        "trustee_id": rec.trustee_id,
                        "paper_id": pid,
                        "centre_id": "GLOBAL",
                        "merkle_root": rec.key_version,
                        "key_id": rec.key_id,
                        "signature_b64": rec.signature_b64,
                        "nonce": req_nonce or f"tr-{time.time_ns()}",
                        "created_at": rec.approved_at_iso,
                    }
                )
                runtime.gz.passport.record_event(pid, "TRUSTEE_APPROVED", "CTR-001", "ALLOW", f"by {claims.user_id}")
                p.command.ingest_event(
                    event_id=f"tr-app-{pid[:12]}-{rec.trustee_id}-{time.time_ns()}",
                    source_module="M2_AUTH",
                    category="TRUSTEE_QUORUM",
                    severity=IncidentSeverity.LOW,
                    action="trustee_batch_approved",
                    result="ALLOW",
                    correlation_id=pid,
                    actor_id=rec.trustee_id,
                    paper_id=pid,
                    metadata={"key_version": rec.key_version},
                )
                rel = p.auth_store.get_release_state(pid)
                cur_cnt = len(rel.approvals) if rel else 0
                q_met = rel.is_quorum_met() if rel else False
                var_hint = "A" if ("_A" in pid or pid.endswith("A")) else ("B" if ("_B" in pid or pid.endswith("B")) else "")
                runtime.publish_live_event(
                    "trustee_approved",
                    "TRUSTEE_CONTROL",
                    f"Trustee {rec.trustee_id} approved {pid} ({cur_cnt}/3)",
                    paper_variant=var_hint,
                    payload={"paper_id": pid, "trustee_id": rec.trustee_id, "current_approvals": cur_cnt, "quorum_met": q_met},
                )
                if q_met:
                    runtime.publish_live_event(
                        "quorum_verified",
                        "TRUSTEE_CONTROL",
                        f"3-of-5 trustee quorum verified for {pid}",
                        paper_variant=var_hint,
                        payload={"paper_id": pid, "current_approvals": cur_cnt, "quorum_met": True},
                    )
                self._send_json(
                    200,
                    {
                        "paper_id": pid,
                        "trustee_id": rec.trustee_id,
                        "key_version": rec.key_version,
                        "current_approvals": cur_cnt,
                        "quorum_met": q_met,
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/trustees/threshold-demo":
                if claims.role not in (Role.ADMIN, Role.TRUSTEE):
                    raise AuthorizationError("Only MFA-verified admin or trustee may run threshold simulation")
                pid = str(body.get("paper_id", "PAPER_A-CTR-001-v1"))
                share_indices = [int(x) for x in body.get("share_indices", [1, 2, 3])]
                if pid not in runtime.threshold_shares:
                    _, shares = runtime.gz.threshold_keys.split_paper_key(pid, runtime.trustee_ids, "demo-ctx")
                    runtime.threshold_shares[pid] = shares
                shares = runtime.threshold_shares[pid]

                # Build authenticated trustee tuples for selected shares (using local TOTP for demo)
                auth_tuples = []
                for idx in share_indices:
                    if not (1 <= idx <= 5):
                        raise CryptoSecurityError(f"Invalid share index: {idx}")
                    uname = f"trustee_{idx}"
                    code = TOTPVerifier.generate_code(runtime.totp_secrets[uname])
                    t_tok = p.auth.login(uname, f"TrusteePass!{idx}0", "127.0.0.1", mfa_code=code)
                    tc, ts = p.auth.authenticate_request(t_tok.access_token)
                    auth_tuples.append((shares[idx - 1], tc, ts))

                reconstructed = runtime.gz.threshold_keys.reconstruct_paper_key(pid, "demo-ctx", auth_tuples)
                self._send_json(
                    200,
                    {
                        "paper_id": pid,
                        "reconstructed_verified": len(reconstructed) == 32,
                        "shares_used": share_indices,
                        "simulation_notice": "RESEARCH SIMULATION ONLY: Key reconstructed in server memory; never sent to browser.",
                    },
                    sec_headers,
                )
                return

            # --- Two-Stage Secure Examination Workflow ---
            if method == "GET" and path == "/api/v1/workflow/status":
                if claims.role not in (Role.ADMIN, Role.SETTER, Role.TRUSTEE, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view workflow status")
                sample_papers = [
                    {
                        "centre_id": gp.centre_id,
                        "paper_id": gp.paper_id,
                        "total_marks": gp.total_marks,
                        "average_difficulty": gp.average_difficulty,
                        "question_count": len(gp.question_ids),
                        "export_approvals": (
                            runtime.approval_gate.get_approval_count(
                                gp.centre_id, gp.paper_id, runtime.merkle_tree.root_hex
                            )
                            if runtime.merkle_tree
                            else 0
                        ),
                    }
                    for gp in list(runtime.balanced_papers.values())[:25]
                ]
                batches_summary = {
                    var: {
                        "variant": var,
                        "centre_count": len(b["papers_by_centre"]),
                        "merkle_root": b["merkle_tree"].root_hex,
                        "merkle_signature_b64": b["merkle_tree"].root_signature_b64,
                        "report": asdict(b["report"]),
                        "created_at": b["created_at"],
                    }
                    for var, b in runtime.paper_batches.items()
                }
                dispatch_rows = runtime.workflow_db.load_centre_dispatch_records()
                self._send_json(
                    200,
                    {
                        "vault_status": asdict(runtime.split_vault.get_status()),
                        "ceremony_status": asdict(runtime.seed_ceremony.get_status()),
                        "generation_report": asdict(runtime.balanced_report) if runtime.balanced_report else None,
                        "batches": batches_summary,
                        "generation_locked": runtime.balanced_generator.locked,
                        "merkle_root": runtime.merkle_tree.root_hex if runtime.merkle_tree else "",
                        "merkle_signature_b64": runtime.merkle_tree.root_signature_b64 if runtime.merkle_tree else "",
                        "release_time_iso": runtime.release_time.isoformat(),
                        "dispatch_quorum": runtime.get_batch_dispatch_quorum(),
                        "paper_a_policy": runtime.get_paper_a_policy(),
                        "emergency_state": runtime.get_emergency_state(),
                        "dispatch_summary": {
                            "total": len(dispatch_rows),
                            "online": sum(1 for r in dispatch_rows if r["mode"] == "ONLINE"),
                            "offline": sum(1 for r in dispatch_rows if r["mode"] == "OFFLINE"),
                            "acknowledged": sum(1 for r in dispatch_rows if r["ack_status"] == "ACKNOWLEDGED"),
                            "pending": sum(1 for r in dispatch_rows if r["ack_status"] != "ACKNOWLEDGED" and r["dispatch_status"] != "FAILED"),
                            "failed": sum(1 for r in dispatch_rows if r["dispatch_status"] == "FAILED" or r["ack_status"] == "FAILED"),
                            "verified": sum(1 for r in dispatch_rows if r["merkle_verified"] and r["encryption_verified"]),
                            "released": sum(1 for r in dispatch_rows if r["release_authorized"]),
                        },
                        "stages": runtime.build_10_stage_status(),
                        "sample_papers": sample_papers,
                        "observer_custodian_key": (
                            (
                                lambda b_w: b_w.shamir_shards[1].share_bytes_b64 if b_w and len(b_w.shamir_shards) >= 2 else ""
                            )(runtime.dispatch_service.get_bundle("CTR-001") or runtime.dispatch_service.get_bundle_b("CTR-001"))
                            if claims.role in (Role.ADMIN, Role.AUDITOR)
                            else ""
                        ),
                        "hq_custodian_key": (
                            (
                                lambda b_w: b_w.shamir_shards[2].share_bytes_b64 if b_w and len(b_w.shamir_shards) >= 3 else ""
                            )(runtime.dispatch_service.get_bundle("CTR-001") or runtime.dispatch_service.get_bundle_b("CTR-001"))
                            if claims.role in (Role.ADMIN, Role.TRUSTEE)
                            else ""
                        ),
                    },
                    sec_headers,
                )
                return

            if method == "GET" and path == "/api/v1/workflow/vault/demo-csv":
                if claims.role not in (Role.ADMIN, Role.SETTER):
                    raise AuthorizationError("Role not permitted")
                self._send_json(
                    200,
                    {"filename": "ghost_paper_3000_biology.csv", "csv_text": generate_demo_biology_csv()},
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/workflow/vault/validate":
                if claims.role not in (Role.ADMIN, Role.SETTER):
                    raise AuthorizationError("Role not permitted to validate dataset")
                enforce_3000 = bool(body.get("enforce_standard_3000", True))
                if "csv_text" in body:
                    _, rep = parse_and_validate_csv(str(body.get("csv_text", "")), enforce_standard_3000=enforce_3000)
                    if not rep.valid:
                        self._send_json(400, {"error": "CSV validation failed", "validation_report": asdict(rep)}, sec_headers)
                        return
                    self._send_json(200, {"valid": True, "count": rep.accepted_count, "validation_report": asdict(rep)}, sec_headers)
                    return
                records = body.get("records", [])
                validate_biology_dataset(records, enforce_standard_3000=enforce_3000)
                self._send_json(200, {"valid": True, "count": len(records)}, sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/vault/upload":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                enforce_3000 = bool(body.get("enforce_standard_3000", True))
                filename = str(body.get("filename", "uploaded.csv"))
                if "csv_text" in body:
                    records, rep = parse_and_validate_csv(str(body.get("csv_text", "")), enforce_standard_3000=enforce_3000)
                    if not rep.valid:
                        p.command.ingest_event(
                            event_id=f"vault-csv-rej-{time.time_ns()}",
                            source_module="M3_DATABASE",
                            category="VAULT_UPLOAD",
                            severity=IncidentSeverity.MEDIUM,
                            action="csv_upload_rejected",
                            result="BLOCK",
                            correlation_id="vault-upload",
                            actor_id=claims.user_id,
                            metadata={"filename": filename, "total_errors": rep.total_errors},
                        )
                        self._send_json(400, {"error": "CSV validation failed", "validation_report": asdict(rep)}, sec_headers)
                        return
                else:
                    records = body.get("records", [])
                summary = runtime.split_vault.ingest_and_encrypt(records, enforce_standard_3000=enforce_3000, source_filename=filename)
                runtime.invalidate_variant_approvals("A")
                runtime.invalidate_variant_approvals("B")
                runtime.paper_batches.clear()
                runtime.balanced_papers.clear()
                runtime.balanced_perms.clear()
                runtime.balanced_report = None
                runtime.merkle_tree = None
                runtime.workflow_db.clear_exam_cycle()
                p.command.ingest_event(
                    event_id=f"vault-enc-{time.time_ns()}",
                    source_module="M3_DATABASE",
                    category="VAULT_UPLOAD",
                    severity=IncidentSeverity.LOW,
                    action="question_bank_encrypted_persisted",
                    result="ALLOW",
                    correlation_id=summary.vault_fingerprint[:16],
                    actor_id=claims.user_id,
                    metadata={"total_questions": summary.total_questions, "vault_fingerprint": summary.vault_fingerprint, "filename": filename},
                )
                runtime.publish_live_event(
                    "vault_secured",
                    "BLACK_BOX",
                    f"Question bank encrypted & persisted ({summary.total_questions} questions)",
                    payload={"total_questions": summary.total_questions, "vault_fingerprint": summary.vault_fingerprint, "filename": filename},
                )
                self._send_json(200, asdict(summary), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/vault/load-demo":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                demo_records = generate_demo_biology_dataset()
                summary = runtime.split_vault.ingest_and_encrypt(demo_records, enforce_standard_3000=True, source_filename="demo_3000_biology.csv")
                runtime.invalidate_variant_approvals("A")
                runtime.invalidate_variant_approvals("B")
                runtime.paper_batches.clear()
                runtime.balanced_papers.clear()
                runtime.balanced_perms.clear()
                runtime.balanced_report = None
                runtime.merkle_tree = None
                runtime.workflow_db.clear_exam_cycle()
                p.command.ingest_event(
                    event_id=f"vault-demo-{time.time_ns()}",
                    source_module="M3_DATABASE",
                    category="VAULT_UPLOAD",
                    severity=IncidentSeverity.LOW,
                    action="question_bank_encrypted_persisted",
                    result="ALLOW",
                    correlation_id=summary.vault_fingerprint[:16],
                    actor_id=claims.user_id,
                    metadata={"total_questions": summary.total_questions, "vault_fingerprint": summary.vault_fingerprint},
                )
                runtime.publish_live_event(
                    "vault_secured",
                    "BLACK_BOX",
                    f"Demo question bank encrypted & persisted ({summary.total_questions} questions)",
                    payload={"total_questions": summary.total_questions, "vault_fingerprint": summary.vault_fingerprint},
                )
                self._send_json(200, asdict(summary), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/ceremony/commit":
                nonce = str(body.get("request_nonce", f"c-{time.time_ns()}"))
                commitment = str(body.get("commitment_hex", ""))
                st = runtime.seed_ceremony.submit_commitment(claims, sess, commitment, nonce)
                runtime.workflow_db.save_ceremony(runtime.seed_ceremony.to_state_dict())
                self._send_json(200, asdict(st), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/ceremony/reveal":
                nonce = str(body.get("request_nonce", f"r-{time.time_ns()}"))
                secret_hex = str(body.get("secret_hex", ""))
                st = runtime.seed_ceremony.reveal_secret(claims, sess, secret_hex, nonce)
                runtime.workflow_db.save_ceremony(runtime.seed_ceremony.to_state_dict())
                self._send_json(200, asdict(st), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/ceremony/lock":
                st = runtime.seed_ceremony.finalize_and_lock(claims, sess)
                runtime.workflow_db.save_ceremony(runtime.seed_ceremony.to_state_dict())
                self._send_json(200, asdict(st), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/generate":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                centre_count = int(body.get("centre_count", 500))
                variant = str(body.get("variant", "A")).upper()
                if variant not in ("A", "B"):
                    raise ValueError("Paper variant must be 'A' or 'B'")
                if variant == "A":
                    if "A" in runtime.paper_batches:
                        p.command.ingest_event(
                            event_id=f"gen-a-dup-{time.time_ns()}",
                            source_module="M2_AUTH",
                            category="PAPER_GENERATION",
                            severity=IncidentSeverity.MEDIUM,
                            action="duplicate_paper_a_blocked",
                            result="BLOCK",
                            correlation_id=runtime.seed_ceremony.session_id,
                            actor_id=claims.user_id,
                            metadata={"variant": "A"},
                        )
                        raise ValueError("Paper A has already been generated; duplicate Paper A generation is blocked")
                    if not bool(body.get("today_is_exam_day", False)):
                        p.command.ingest_event(
                            event_id=f"gen-a-unconfirmed-{time.time_ns()}",
                            source_module="M2_AUTH",
                            category="PAPER_GENERATION",
                            severity=IncidentSeverity.MEDIUM,
                            action="paper_a_exam_day_unconfirmed",
                            result="BLOCK",
                            correlation_id=runtime.seed_ceremony.session_id,
                            actor_id=claims.user_id,
                            metadata={"variant": "A"},
                        )
                        raise AuthorizationError("Paper A generation requires explicit 'TODAY IS EXAM DAY' confirmation")
                    policy = runtime.get_paper_a_policy()
                    if not policy["within_exam_window"]:
                        p.command.ingest_event(
                            event_id=f"gen-a-sched-{time.time_ns()}",
                            source_module="M2_AUTH",
                            category="PAPER_GENERATION",
                            severity=IncidentSeverity.HIGH,
                            action="paper_a_schedule_blocked",
                            result="BLOCK",
                            correlation_id=runtime.seed_ceremony.session_id,
                            actor_id=claims.user_id,
                            metadata={"release_time_iso": policy["release_time_iso"], "seconds_until_exam": policy["seconds_until_exam"]},
                        )
                        raise AuthorizationError(policy["blocked_reason"])
                seed = runtime.seed_ceremony.get_locked_seed()
                blind_index = runtime.split_vault.get_blind_selection_index()
                papers, rep, perms = runtime.balanced_generator.generate_papers(
                    blind_index=blind_index,
                    derived_seed=seed,
                    session_id=runtime.seed_ceremony.session_id,
                    centre_count=centre_count,
                    variant=variant,
                )
                tree = MerkleCommitmentTree(papers)
                tree.sign_and_audit_root(p.kms, "k-gen", claims.user_id, p.command, runtime.seed_ceremony.session_id)
                runtime.invalidate_variant_approvals(variant)
                created_at = datetime.now(timezone.utc).isoformat()
                papers_by_centre = {gp.centre_id: gp for gp in papers}
                runtime.paper_batches[variant] = {
                    "papers_by_centre": papers_by_centre,
                    "perms": perms,
                    "report": rep,
                    "merkle_tree": tree,
                    "created_at": created_at,
                }
                if variant == "A" or not runtime.balanced_papers:
                    runtime.balanced_papers = papers_by_centre
                    runtime.balanced_perms = perms
                    runtime.balanced_report = rep
                    runtime.merkle_tree = tree

                # Persist batch & papers to SQLite
                persisted_papers = []
                for gp in papers:
                    _, proof = tree.get_inclusion_proof(gp.centre_id)
                    fp = tree.hash_leaf(tree.canonicalize_paper(gp))
                    persisted_papers.append(
                        {
                            "paper_id": gp.paper_id,
                            "centre_id": gp.centre_id,
                            "session_id": gp.session_id,
                            "policy_version": gp.policy_version,
                            "question_ids": list(gp.question_ids),
                            "total_marks": gp.total_marks,
                            "average_difficulty": gp.average_difficulty,
                            "topic_counts": gp.topic_counts,
                            "setter_counts": gp.setter_counts,
                            "difficulty_counts": gp.difficulty_counts,
                            "option_perm_commitments": gp.option_perm_commitments,
                            "perms": {qid: list(perm) for qid, perm in perms[gp.centre_id].items()},
                            "paper_fingerprint": fp,
                            "merkle_proof": [asdict(s) for s in proof],
                            "created_at": created_at,
                        }
                    )
                runtime.workflow_db.save_paper_batch(
                    variant=variant,
                    batch_meta={
                        "batch_id": f"BATCH-{runtime.seed_ceremony.session_id}-{variant}",
                        "session_id": runtime.seed_ceremony.session_id,
                        "centre_count": centre_count,
                        "merkle_root": tree.root_hex,
                        "merkle_signature_b64": tree.root_signature_b64,
                        "locked": runtime.balanced_generator.locked,
                        "report": asdict(rep),
                        "hmac_key_b64": base64.b64encode(runtime.balanced_generator._permutator._hmac_key).decode("ascii"),
                        "created_at": created_at,
                    },
                    papers=persisted_papers,
                )
                runtime.workflow_db.save_kms_state(p.kms)
                if variant == "A":
                    pre_scope = "PREAUTH-BATCH-A"
                    pre_rel = p.auth_store.get_release_state(pre_scope)
                    if pre_rel and pre_rel.approvals:
                        new_scope = f"BATCH-A-{tree.root_hex[:16]}"
                        new_rel = PaperReleaseState(new_scope, runtime.release_time)
                        for tid, t_dt in pre_rel.approvals.items():
                            new_rel.approvals[tid] = t_dt
                            rec_new = p.trustee_crypto.create_signed_approval(new_scope, tid, f"k-tr-{tid.split('-')[-1]}")
                            p.trustee_crypto._signed_approvals.setdefault(new_scope, []).append(rec_new)
                            runtime.workflow_db.save_trustee_approval(
                                scope=f"paper:{new_scope}",
                                trustee_id=tid,
                                merkle_root=rec_new.key_version,
                                key_id=rec_new.key_id,
                                signature_b64=rec_new.signature_b64,
                                created_at=rec_new.approved_at_iso,
                            )
                        p.auth_store.set_release_state(new_rel)
                runtime.publish_live_event(
                    "paper_generated",
                    "PAPER_GENERATION",
                    f"Paper {variant} generated for {centre_count} centres",
                    paper_variant=variant,
                    payload={"centre_count": centre_count, "merkle_root": tree.root_hex},
                )
                self._send_json(
                    200,
                    {
                        "variant": variant,
                        "report": asdict(rep),
                        "merkle_root": tree.root_hex,
                        "merkle_signature_b64": tree.root_signature_b64,
                        "verified": True,
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/workflow/generate/lock":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                runtime.balanced_generator.locked = True
                self._send_json(200, {"locked": True}, sec_headers)
                return

            if method == "GET" and path == "/api/v1/workflow/merkle/verify":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to verify Merkle proofs")
                if runtime.merkle_tree is None:
                    raise ValueError("No Merkle commitment tree generated yet")
                cid = qs.get("centre_id", ["CTR-001"])[0]
                res = runtime.merkle_tree.verify_centre(cid)
                _, proof = runtime.merkle_tree.get_inclusion_proof(cid)
                self._send_json(
                    200,
                    {**asdict(res), "proof": [asdict(step) for step in proof]},
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/workflow/merkle/tamper-sim":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to run tamper simulation")
                if runtime.merkle_tree is None:
                    raise ValueError("No Merkle commitment tree generated yet")
                cid = str(body.get("centre_id", "CTR-001"))
                res = runtime.merkle_tree.simulate_insider_tamper(cid)
                self._send_json(200, asdict(res), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/export/approve":
                if runtime.merkle_tree is None:
                    raise ValueError("No Merkle commitment tree generated yet")
                cid = str(body.get("centre_id", "CTR-001"))
                paper = runtime.balanced_papers.get(cid)
                if paper is None:
                    raise KeyError(cid)
                key_idx = claims.user_id.split("-")[-1]
                nonce = str(body.get("request_nonce", f"exp-{time.time_ns()}"))
                rec = runtime.approval_gate.submit_approval(
                    claims, sess, cid, paper.paper_id, runtime.merkle_tree.root_hex, f"k-tr-{key_idx}", nonce
                )
                cnt = runtime.approval_gate.get_approval_count(cid, paper.paper_id, runtime.merkle_tree.root_hex)
                self._send_json(
                    200,
                    {"centre_id": cid, "paper_id": paper.paper_id, "approvals": cnt, "quorum_met": cnt >= 3, "trustee_id": rec.trustee_id},
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/workflow/export/decrypt":
                if runtime.merkle_tree is None:
                    raise ValueError("No Merkle commitment tree generated yet")
                cid = str(body.get("centre_id", "CTR-001"))
                paper = runtime.balanced_papers.get(cid)
                if paper is None:
                    raise KeyError(cid)
                decrypted = runtime.approval_gate.decrypt_approved_paper(
                    claims,
                    sess,
                    paper,
                    runtime.merkle_tree.root_hex,
                    runtime.split_vault,
                    runtime.balanced_perms[cid],
                )
                self._send_json(200, decrypted, sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/demo-ceremony":
                if os.environ.get("GP_DEV_BYPASS_LOGIN") != "1":
                    raise AuthorizationError("Demo ceremony helper is disabled outside local dev mode")
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                for idx in (1, 2, 3):
                    uname = f"trustee_{idx}"
                    uid = f"u-tr-{idx}"
                    t_tok = p.auth.login(uname, f"TrusteePass!{idx}0", "127.0.0.1", mfa_code=TOTPVerifier.generate_code(runtime.totp_secrets[uname]))
                    tc, ts = p.auth.authenticate_request(t_tok.access_token)
                    sec_hex = hashlib.sha256(f"demo-secret-{idx}-{runtime.seed_ceremony.session_id}".encode()).hexdigest()[:32]
                    comm = TrusteeSeedCeremony.compute_commitment(runtime.seed_ceremony.session_id, runtime.seed_ceremony.session_nonce, uid, sec_hex)
                    runtime.seed_ceremony.submit_commitment(tc, ts, comm, f"dc-{idx}-{time.time_ns()}")
                    runtime.seed_ceremony.reveal_secret(tc, ts, sec_hex, f"dr-{idx}-{time.time_ns()}")
                st = runtime.seed_ceremony.finalize_and_lock(claims, sess)
                runtime.workflow_db.save_ceremony(runtime.seed_ceremony.to_state_dict())
                self._send_json(200, asdict(st), sec_headers)
                return

            if method == "POST" and path == "/api/v1/workflow/demo-export-quorum":
                if os.environ.get("GP_DEV_BYPASS_LOGIN") != "1":
                    raise AuthorizationError("Demo export quorum helper is disabled outside local dev mode")
                if runtime.merkle_tree is None:
                    raise ValueError("No Merkle commitment tree generated yet")
                cid = str(body.get("centre_id", "CTR-001"))
                paper = runtime.balanced_papers.get(cid)
                if paper is None:
                    raise KeyError(cid)
                for idx in (1, 2, 3):
                    uname = f"trustee_{idx}"
                    t_tok = p.auth.login(uname, f"TrusteePass!{idx}0", "127.0.0.1", mfa_code=TOTPVerifier.generate_code(runtime.totp_secrets[uname]))
                    tc, ts = p.auth.authenticate_request(t_tok.access_token)
                    runtime.approval_gate.submit_approval(
                        tc, ts, cid, paper.paper_id, runtime.merkle_tree.root_hex, f"k-tr-{idx}", f"de-{idx}-{time.time_ns()}"
                    )
                cnt = runtime.approval_gate.get_approval_count(cid, paper.paper_id, runtime.merkle_tree.root_hex)
                self._send_json(200, {"centre_id": cid, "approvals": cnt, "quorum_met": cnt >= 3}, sec_headers)
                return

            # --- Portal 1 Dispatch, Portal 2 Centre Server, Portal 3 Student CBT, Red-Team, Leak Intel & Audit ---
            if method == "POST" and path == "/api/v1/workflow/release-time":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                offset_sec = body.get("offset_seconds")
                if offset_sec is not None:
                    runtime.release_time = datetime.now(timezone.utc) + timedelta(seconds=int(offset_sec))
                elif body.get("release_time_iso"):
                    runtime.release_time = datetime.fromisoformat(str(body["release_time_iso"]))
                runtime.workflow_db.set_config("release_time_iso", runtime.release_time.isoformat())
                self._send_json(200, {"release_time_iso": runtime.release_time.isoformat()}, sec_headers)
                return

            if method == "GET" and path == "/api/v1/workflow/centres":
                if claims.role not in (Role.ADMIN, Role.AUDITOR, Role.TRUSTEE):
                    raise AuthorizationError("Role not permitted to view centre dispatch table")
                offset = max(0, int(qs.get("offset", ["0"])[0]))
                limit = max(1, min(500, int(qs.get("limit", ["50"])[0])))
                search = qs.get("search", [""])[0].strip().upper()
                all_rows = runtime.workflow_db.load_centre_dispatch_records()
                if search:
                    all_rows = [r for r in all_rows if search in r["centre_id"].upper() or search in r["centre_name"].upper()]
                sliced = [
                    {
                        "centre_id": r["centre_id"],
                        "centre_name": r["centre_name"],
                        "mode": r["mode"],
                        "paper_a_id": r["paper_a_id"],
                        "paper_b_id": r["paper_b_id"],
                        "paper_a_fingerprint": r["paper_a_fingerprint"],
                        "paper_b_fingerprint": r["paper_b_fingerprint"],
                        "encryption_status": r["encryption_status"],
                        "trustee_approval_status": r["trustee_approval_status"],
                        "dispatch_status": r["dispatch_status"],
                        "ack_status": r["ack_status"],
                        "ack_timestamp": r["ack_timestamp"],
                        "last_verified_timestamp": r["last_verified_timestamp"],
                        "merkle_verified": bool(r["merkle_verified"]),
                        "encryption_verified": bool(r["encryption_verified"]),
                        "release_authorized": bool(r["release_authorized"]),
                        "delivery_attempts": r["delivery_attempts"],
                    }
                    for r in all_rows[offset : offset + limit]
                ]
                self._send_json(
                    200,
                    {"total": len(all_rows), "offset": offset, "limit": limit, "centres": sliced},
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/workflow/dispatch":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                req_var = str(body.get("variant", "")).strip().upper()
                qa = runtime.get_variant_quorum("A")
                qb = runtime.get_variant_quorum("B")

                if req_var in ("A", "B"):
                    if req_var not in runtime.paper_batches:
                        raise ValueError(f"Generate Paper {req_var} before dispatching to centres")
                    qv = qa if req_var == "A" else qb
                    if not qv["quorum_met"]:
                        p.command.ingest_event(
                            event_id=f"disp-blocked-{time.time_ns()}",
                            source_module="M2_AUTH",
                            category="TRUSTEE_QUORUM",
                            severity=IncidentSeverity.HIGH,
                            action="dispatch_blocked_missing_quorum",
                            result="BLOCK",
                            correlation_id=qv["scope_key"],
                            actor_id=claims.user_id,
                            metadata={"variant": req_var, "current_approvals": qv["current"], "required": 3},
                        )
                        raise AuthorizationError(
                            f"AWAITING TRUSTEE APPROVAL FOR PAPER {req_var} — {qv['remaining']} REQUIRED ({qv['current']}/3 verified)"
                        )
                    b = runtime.paper_batches[req_var]
                    summary = runtime.dispatch_service.dispatch_variant_to_centres(
                        variant=req_var,
                        papers=list(b["papers_by_centre"].values()),
                        tree=b["merkle_tree"],
                        perms=b["perms"],
                        vault=runtime.split_vault,
                        signing_key_id="k-gen",
                        actor_id=claims.user_id,
                        quorum_approvals_count=qv["current"],
                        release_time_utc=runtime.release_time,
                    )
                elif "A" in runtime.paper_batches and "B" in runtime.paper_batches and qa["quorum_met"] and qb["quorum_met"]:
                    batch_a = runtime.paper_batches["A"]
                    batch_b = runtime.paper_batches["B"]
                    idem_key = str(body.get("idempotency_key", ""))
                    summary = runtime.dispatch_service.dispatch_ab_to_centres(
                        papers_a=list(batch_a["papers_by_centre"].values()),
                        tree_a=batch_a["merkle_tree"],
                        perms_a=batch_a["perms"],
                        papers_b=list(batch_b["papers_by_centre"].values()),
                        tree_b=batch_b["merkle_tree"],
                        perms_b=batch_b["perms"],
                        vault=runtime.split_vault,
                        signing_key_id="k-gen",
                        actor_id=claims.user_id,
                        quorum_approvals_count=min(qa["current"], qb["current"]),
                        release_time_utc=runtime.release_time,
                        idempotency_key=idem_key,
                    )
                else:
                    # Dispatch whichever single variant is generated & quorum-verified
                    ready_var = "B" if ("B" in runtime.paper_batches and qb["quorum_met"]) else ("A" if ("A" in runtime.paper_batches and qa["quorum_met"]) else "")
                    if not ready_var:
                        quorum = runtime.get_batch_dispatch_quorum()
                        raise AuthorizationError(
                            f"AWAITING TRUSTEE APPROVAL — {quorum['remaining']} REQUIRED ({quorum['current']}/3 verified)"
                        )
                    b = runtime.paper_batches[ready_var]
                    qv = qa if ready_var == "A" else qb
                    summary = runtime.dispatch_service.dispatch_variant_to_centres(
                        variant=ready_var,
                        papers=list(b["papers_by_centre"].values()),
                        tree=b["merkle_tree"],
                        perms=b["perms"],
                        vault=runtime.split_vault,
                        signing_key_id="k-gen",
                        actor_id=claims.user_id,
                        quorum_approvals_count=qv["current"],
                        release_time_utc=runtime.release_time,
                    )
                rows = runtime.workflow_db.load_centre_dispatch_records()
                runtime.publish_live_event(
                    "papers_dispatched",
                    "CENTRE_DISPATCH",
                    f"Dispatched Paper A & B to {summary.get('total_dispatched', len(rows))} centres ({summary.get('online_count', 0)} online, {summary.get('offline_count', 0)} offline)",
                    payload={
                        "total_dispatched": summary.get("total_dispatched", len(rows)),
                        "online_count": summary.get("online_count", 0),
                        "offline_count": summary.get("offline_count", 0),
                    },
                )
                self._send_json(
                    200,
                    {
                        **summary,
                        "centres": [
                            {
                                "centre_id": r["centre_id"],
                                "centre_name": r["centre_name"],
                                "paper_a_id": r["paper_a_id"],
                                "paper_b_id": r["paper_b_id"],
                                "paper_a_fingerprint": r["paper_a_fingerprint"],
                                "paper_b_fingerprint": r["paper_b_fingerprint"],
                                "mode": r["mode"],
                                "dispatch_status": r["dispatch_status"],
                                "ack_status": r["ack_status"],
                                "ack_timestamp": r["ack_timestamp"],
                            }
                            for r in rows[:50]
                        ],
                    },
                    sec_headers,
                )
                return

            # --- Emergency Paper B Backup & Activation Workflow ---
            if method == "POST" and path == "/api/v1/emergency/declare-a-failure":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Only MFA-verified admin or auditor may declare Paper A failure")
                if claims.role == Role.ADMIN:
                    p.auth.access_controller.authorize_admin_operation(claims, sess)
                reason = str(body.get("reason", "")).strip()
                if len(reason) < 3:
                    raise ValueError("Failure reason is required to declare Paper A failed/revoked")
                em = runtime.get_emergency_state()
                if em["paper_a_status"] != "ACTIVE":
                    raise ValueError("Paper A has already been declared failed/revoked")
                now_iso = datetime.now(timezone.utc).isoformat()
                req_id = f"REP-{int(time.time())}-{hashlib.sha256(reason.encode()).hexdigest()[:8]}"
                em.update(
                    {
                        "active_variant": "NONE",
                        "paper_a_status": "FAILED",
                        "paper_a_failure_reason": reason,
                        "paper_a_failed_by": claims.user_id,
                        "paper_a_failed_at": now_iso,
                        "replacement_request_id": req_id,
                        "replacement_requested_by": claims.user_id,
                        "replacement_requested_at": now_iso,
                        "paper_b_status": "REQUESTED",
                    }
                )
                runtime.save_emergency_state(em)
                wiped = runtime.centre_server.wipe_all_ram_sessions(claims.user_id)
                p.command.ingest_event(
                    event_id=f"em-fail-a-{time.time_ns()}",
                    source_module="M8_FORENSICS",
                    category="EMERGENCY_BACKUP",
                    severity=IncidentSeverity.CRITICAL,
                    action="paper_a_declared_failed_revoked",
                    result="BLOCK",
                    correlation_id=req_id,
                    actor_id=claims.user_id,
                    metadata={"reason": reason, "wiped_ram_sessions": wiped},
                )
                self._send_json(200, em, sec_headers)
                return

            if method == "POST" and path == "/api/v1/emergency/authorise-b":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                em = runtime.get_emergency_state()
                if em["paper_a_status"] != "FAILED":
                    raise AuthorizationError("Cannot authorise Paper B while Paper A is active")
                req_id = str(body.get("replacement_request_id", "")).strip()
                if not req_id or req_id != em["replacement_request_id"] or req_id in em["used_activation_ids"]:
                    raise AuthorizationError("Invalid or replayed Paper B replacement activation request ID")
                if em["paper_b_status"] in ("AUTHORISED", "RELEASED"):
                    raise AuthorizationError("Paper B replacement already authorised")
                qb = runtime.get_variant_quorum("B")
                if not qb["quorum_met"]:
                    raise AuthorizationError(f"Paper B lacks its own 3-of-5 trustee quorum ({qb['current']}/3)")
                if "B" not in runtime.paper_batches or not runtime.workflow_db.load_centre_dispatch_records():
                    raise ValueError("Paper B must be generated and dispatched in advance before activation")
                now_iso = datetime.now(timezone.utc).isoformat()
                em["paper_b_status"] = "AUTHORISED"
                em["paper_b_authorised_by"] = claims.user_id
                em["paper_b_authorised_at"] = now_iso
                em["used_activation_ids"] = [*em["used_activation_ids"], req_id]
                runtime.save_emergency_state(em)
                p.command.ingest_event(
                    event_id=f"em-auth-b-{time.time_ns()}",
                    source_module="M2_AUTH",
                    category="EMERGENCY_BACKUP",
                    severity=IncidentSeverity.HIGH,
                    action="paper_b_replacement_authorised",
                    result="ALLOW",
                    correlation_id=req_id,
                    actor_id=claims.user_id,
                    metadata={"paper_b_scope": qb["scope_key"]},
                )
                self._send_json(200, em, sec_headers)
                return

            if method == "POST" and path == "/api/v1/emergency/release-b":
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to release Paper B")
                if claims.role == Role.ADMIN:
                    p.auth.access_controller.authorize_admin_operation(claims, sess)
                em = runtime.get_emergency_state()
                if em["active_variant"] == "A" or em["paper_a_status"] == "ACTIVE":
                    raise AuthorizationError("Conflicting release blocked: Paper A is still active")
                if em["paper_b_status"] != "AUTHORISED":
                    raise AuthorizationError("Paper B must be authorised before release")
                if datetime.now(timezone.utc) < runtime.release_time:
                    raise AuthorizationError("Early release blocked: scheduled release time T has not arrived")
                qb = runtime.get_variant_quorum("B")
                if not qb["quorum_met"]:
                    raise AuthorizationError("Paper B trustee quorum check failed")
                now_iso = datetime.now(timezone.utc).isoformat()
                em["active_variant"] = "B"
                em["paper_b_status"] = "RELEASED"
                em["paper_b_released_at"] = now_iso
                runtime.save_emergency_state(em)
                p.command.ingest_event(
                    event_id=f"em-rel-b-{time.time_ns()}",
                    source_module="M5_HARDWARE",
                    category="EMERGENCY_BACKUP",
                    severity=IncidentSeverity.HIGH,
                    action="paper_b_emergency_released",
                    result="ALLOW",
                    correlation_id=em["replacement_request_id"],
                    actor_id=claims.user_id,
                    metadata={"paper_b_scope": qb["scope_key"]},
                )
                self._send_json(200, em, sec_headers)
                return

            if method == "GET" and path == "/api/v1/centre/status":
                if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to view centre server")
                cid = qs.get("centre_id", ["CTR-001"])[0]
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="CROSS_CENTRE_ACCESS_ATTEMPT",
                        category="ENCRYPTION_KEYS",
                        severity="CRITICAL",
                        action_taken="BLOCKED",
                        evidence={"actor_id": claims.user_id, "actor_centre_id": claims.centre_id, "target_centre_id": cid},
                        source_module="M2_AUTH",
                    )
                    raise AuthorizationError("IDOR blocked: centre cannot inspect another centre")
                b = runtime.dispatch_service.get_bundle(cid)
                bb = runtime.dispatch_service.get_bundle_b(cid)
                active_bundle = b or bb
                rec = runtime.workflow_db.load_centre_dispatch_record(cid)
                ram = runtime.centre_server.get_active_ram_session(cid)
                self._send_json(
                    200,
                    {
                        "centre_id": cid,
                        "centre_name": rec["centre_name"] if rec else f"Examination Centre {cid.split('-')[-1]}",
                        "dispatched": active_bundle is not None,
                        "paper_a_dispatched": b is not None,
                        "paper_b_dispatched": bb is not None,
                        "mode": ("OFFLINE" if active_bundle.is_offline else "ONLINE") if active_bundle else "NONE",
                        "paper_id": b.paper_id if b else "",
                        "paper_b_id": bb.paper_id if bb else "",
                        "paper_a_fingerprint": rec["paper_a_fingerprint"] if rec else "",
                        "paper_b_fingerprint": rec["paper_b_fingerprint"] if rec else "",
                        "merkle_root": active_bundle.merkle_root if active_bundle else "",
                        "merkle_verified": bool(rec["merkle_verified"]) if rec else False,
                        "encryption_verified": bool(rec["encryption_verified"]) if rec else False,
                        "ack_status": rec["ack_status"] if rec else "PENDING",
                        "ack_timestamp": rec["ack_timestamp"] if rec else "",
                        "last_verified_timestamp": rec["last_verified_timestamp"] if rec else "",
                        "release_authorized": bool(rec["release_authorized"]) if rec else False,
                        "release_time_iso": runtime.release_time.isoformat(),
                        "release_time_arrived": datetime.now(timezone.utc) >= runtime.release_time,
                        "emergency_state": runtime.get_effective_centre_emergency(cid),
                        "offline_token_bytes": len(active_bundle.offline_token_bytes) if active_bundle else 0,
                        "ml_kem_768_supported": active_bundle.ml_kem_768_supported if active_bundle else False,
                        "key_establishment_note": active_bundle.key_establishment_note if active_bundle else "",
                        "shard_hashes": (
                            [{"share_index": s.share_index, "shard_sha256": s.shard_sha256} for s in active_bundle.shamir_shards]
                            if active_bundle
                            else []
                        ),
                        "centre_custodian_key": (
                            (b or active_bundle).shamir_shards[0].share_bytes_b64
                            if (b or active_bundle) and len((b or active_bundle).shamir_shards) >= 1 and claims.role in (Role.ADMIN, Role.CENTRE)
                            else ""
                        ),
                        "demo_shard_keys": (
                            [{"share_index": s.share_index, "key": s.share_bytes_b64} for s in (b or active_bundle).shamir_shards[:3]]
                            if (b or active_bundle) and claims.role in (Role.ADMIN, Role.CENTRE)
                            else []
                        ),
                        "ram_session": (
                            {
                                "active": True,
                                "paper_id": ram.paper_id,
                                "created_at_iso": ram.created_at_iso,
                                "expires_at_epoch": ram.expires_at_epoch,
                                "student_dispatch_enabled": ram.student_dispatch_enabled,
                            }
                            if ram
                            else {"active": False, "student_dispatch_enabled": False}
                        ),
                    },
                    sec_headers,
                )
                return

            if method == "POST" and path == "/api/v1/centre/verify":
                if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted")
                cid = str(body.get("centre_id", "CTR-001"))
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="CROSS_CENTRE_ACCESS_ATTEMPT",
                        category="ENCRYPTION_KEYS",
                        severity="CRITICAL",
                        action_taken="BLOCKED",
                        evidence={"actor_id": claims.user_id, "actor_centre_id": claims.centre_id, "target_centre_id": cid},
                        source_module="M2_AUTH",
                    )
                    raise AuthorizationError("IDOR blocked: centre cannot verify another centre")
                tree_a = runtime.paper_batches["A"]["merkle_tree"] if "A" in runtime.paper_batches else None
                tree_b = runtime.paper_batches["B"]["merkle_tree"] if "B" in runtime.paper_batches else None
                if tree_a is None and tree_b is None:
                    raise ValueError("No generated paper Merkle tree available")
                try:
                    res = runtime.centre_server.verify_centre_full(
                        cid, tree_a, tree_b, runtime.release_time, claims.user_id
                    )
                except DispatchError as exc:
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="PACKAGE_TAMPER_DETECTED",
                        category="PAPER_INTEGRITY",
                        severity="CRITICAL",
                        action_taken="BLOCKED",
                        exam_id=runtime.seed_ceremony.session_id,
                        evidence={"reason": str(exc)},
                        source_module="M4_CRYPTO",
                    )
                    raise
                runtime.publish_live_event(
                    "centre_verified",
                    "CENTRE_PORTAL",
                    f"Centre {cid} verified package integrity",
                    centre_id=cid,
                    payload={"verified": bool(res.get("verified", True))},
                )
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/centre/verify-merkle":
                if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted")
                cid = str(body.get("centre_id", "CTR-001"))
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    raise AuthorizationError("IDOR blocked")
                tree = runtime.merkle_tree
                if tree is None:
                    if "A" in runtime.paper_batches:
                        tree = runtime.paper_batches["A"]["merkle_tree"]
                    elif "B" in runtime.paper_batches:
                        tree = runtime.paper_batches["B"]["merkle_tree"]
                if tree is None:
                    raise ValueError("Merkle tree not available")
                res = runtime.centre_server.verify_centre_merkle(cid, tree)
                self._send_json(200, asdict(res), sec_headers)
                return

            if method == "POST" and path == "/api/v1/centre/unlock-online":
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to unlock centre")
                cid = str(body.get("centre_id", "CTR-001"))
                device_id = str(body.get("device_id", "")).strip()
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="CROSS_CENTRE_ACCESS_ATTEMPT",
                        category="ENCRYPTION_KEYS",
                        severity="CRITICAL",
                        action_taken="BLOCKED",
                        device_id=device_id,
                        evidence={"actor_id": claims.user_id, "actor_centre_id": claims.centre_id, "target_centre_id": cid},
                        source_module="M2_AUTH",
                    )
                    raise AuthorizationError("IDOR blocked")
                susp, susp_reason = runtime.paper_tracker.is_device_suspended(cid)
                if susp:
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="DEVICE_IDENTITY_MISMATCH",
                        category="DEVICE_TIME",
                        severity="CRITICAL",
                        action_taken="BLOCKED",
                        device_id=device_id,
                        evidence={"reason": f"Device suspended: {susp_reason}"},
                        source_module="M5_HARDWARE",
                    )
                    raise AuthorizationError(f"Centre device suspended pending investigation: {susp_reason}")
                if device_id and device_id not in p.device_registry._devices:
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="UNREGISTERED_DEVICE_ACCESS",
                        category="DEVICE_TIME",
                        severity="CRITICAL",
                        action_taken="BLOCKED",
                        device_id=device_id,
                        evidence={"reason": f"Unregistered device {device_id}"},
                        source_module="M5_HARDWARE",
                    )
                    raise AuthorizationError(f"Unregistered device rejected: {device_id}")
                em = runtime.get_effective_centre_emergency(cid)
                req_var = str(body.get("variant", em["active_variant"])).upper()
                if "variant" not in body and req_var == "A" and runtime.dispatch_service.get_bundle(cid) is None and runtime.dispatch_service.get_bundle_b(cid) is not None:
                    if em["paper_b_status"] == "RELEASED":
                        req_var = "B"
                    else:
                        raise DispatchError(
                            f"Paper A has not been dispatched to {cid} yet (Paper B is in standby until emergency release or Outage Failover)"
                        )
                if req_var == "NONE" or (req_var == "A" and em["paper_a_status"] != "ACTIVE"):
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="UNAUTHORISED_PAPER_ACCESS",
                        category="PAPER_ACCESS",
                        severity="HIGH",
                        action_taken="BLOCKED",
                        paper_variant="A",
                        device_id=device_id,
                        evidence={"reason": "Paper A failed/revoked"},
                        source_module="M2_AUTH",
                    )
                    raise AuthorizationError("Paper A has failed/been revoked and cannot be released")
                if req_var == "B" and em["paper_b_status"] != "RELEASED":
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="UNAUTHORISED_PAPER_ACCESS",
                        category="PAPER_ACCESS",
                        severity="HIGH",
                        action_taken="BLOCKED",
                        paper_variant="B",
                        device_id=device_id,
                        evidence={"reason": "Paper B not authorised/released"},
                        source_module="M2_AUTH",
                    )
                    raise AuthorizationError("Paper B is locked until emergency authorisation and release")
                b = runtime.dispatch_service.get_bundle_b(cid) if req_var == "B" else runtime.dispatch_service.get_bundle(cid)
                if b is None:
                    raise DispatchError(f"No Paper {req_var} bundle dispatched for {cid}")
                if "keys" in body or "provided_shards" in body:
                    raw_keys = body.get("keys")
                    if raw_keys is not None:
                        if not isinstance(raw_keys, list) or len(raw_keys) < 3:
                            raise DispatchError("Three keys are required to unlock the paper for students")
                        clean_keys = [str(k or "").strip() for k in raw_keys]
                        if any(not k for k in clean_keys):
                            raise DispatchError("All three keys must be entered before unlocking")
                        if len(set(clean_keys)) < 3:
                            raise DispatchError("Three distinct keys are required (duplicate key rejected)")
                        key_to_idx = {s.share_bytes_b64: s.share_index for s in b.shamir_shards}
                        provided = []
                        for pos, k_val in enumerate(clean_keys[:3], start=1):
                            if k_val in key_to_idx:
                                provided.append((key_to_idx[k_val], k_val))
                            else:
                                # Pass mismatched key bytes under the positional shard index so unlock_online_shamir logs & rejects it
                                fallback_idx = b.shamir_shards[pos - 1].share_index if pos - 1 < len(b.shamir_shards) else pos
                                provided.append((fallback_idx, base64.b64encode(k_val.encode("utf-8")).decode("ascii")))
                    else:
                        raw_shards = body.get("provided_shards") or []
                        if len(raw_shards) < 3:
                            raise DispatchError("Three keys are required to unlock the paper for students")
                        provided = [
                            (int(item["share_index"]), str(item["share_bytes_b64"]).strip())
                            for item in raw_shards
                        ]
                else:
                    indices = [int(x) for x in body.get("shard_indices", [1, 2, 3])]
                    shard_map = {s.share_index: s.share_bytes_b64 for s in b.shamir_shards}
                    provided = [(idx, shard_map[idx]) for idx in indices if idx in shard_map]
                try:
                    ram = runtime.centre_server.unlock_online_shamir(
                        cid, provided, claims.user_id, release_time_utc=runtime.release_time, variant=req_var
                    )
                except DispatchError as exc:
                    msg = str(exc)
                    is_early = "early" in msg.lower() or "release time" in msg.lower() or "scheduled" in msg.lower()
                    runtime.paper_tracker.record_backend_event(
                        centre_id=cid,
                        event_type="EARLY_DECRYPTION_ATTEMPT" if is_early else "PACKAGE_TAMPER_DETECTED",
                        category="PAPER_ACCESS" if is_early else "PAPER_INTEGRITY",
                        severity="HIGH" if is_early else "CRITICAL",
                        action_taken="BLOCKED",
                        paper_variant=req_var,
                        paper_id=b.paper_id,
                        device_id=device_id,
                        evidence={"reason": msg},
                        source_module="M5_HARDWARE",
                    )
                    raise
                runtime.paper_tracker.record_backend_event(
                    centre_id=cid,
                    event_type="AUTHORISED_ACCESS",
                    category="PAPER_ACCESS",
                    severity="INFO",
                    action_taken="ALLOWED",
                    exam_id=runtime.seed_ceremony.session_id,
                    paper_variant=req_var,
                    paper_id=ram.paper_id,
                    device_id=device_id or "ONLINE-CENTRE-SERVER",
                    evidence={"actor_id": claims.user_id, "mode": "ONLINE"},
                    source_module="M5_HARDWARE",
                )
                runtime.publish_live_event(
                    "centre_unlocked",
                    "CENTRE_PORTAL",
                    f"Centre {cid} unlocked Paper {req_var} (online Shamir)",
                    centre_id=cid,
                    paper_variant=req_var,
                    payload={"paper_id": ram.paper_id, "mode": "ONLINE"},
                )
                self._send_json(200, {"unlocked": True, "variant": req_var, "paper_id": ram.paper_id, "student_dispatch_enabled": ram.student_dispatch_enabled}, sec_headers)
                return

            if method == "POST" and path == "/api/v1/centre/unlock-offline":
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to unlock offline centre")
                cid = str(body.get("centre_id", "CTR-001"))
                if claims.role == Role.CENTRE and claims.centre_id != cid:
                    raise AuthorizationError("IDOR blocked")
                em = runtime.get_effective_centre_emergency(cid)
                req_var = str(body.get("variant", em["active_variant"])).upper()
                if "variant" not in body and req_var == "A" and runtime.dispatch_service.get_bundle(cid) is None and runtime.dispatch_service.get_bundle_b(cid) is not None:
                    if em["paper_b_status"] == "RELEASED":
                        req_var = "B"
                    else:
                        raise DispatchError(
                            f"Paper A has not been dispatched to {cid} yet (Paper B is in standby until emergency release or Outage Failover)"
                        )
                if req_var == "NONE" or (req_var == "A" and em["paper_a_status"] != "ACTIVE"):
                    raise AuthorizationError("Paper A has failed/been revoked and cannot be released")
                if req_var == "B" and em["paper_b_status"] != "RELEASED":
                    raise AuthorizationError("Paper B is locked until emergency authorisation and release")
                b = runtime.dispatch_service.get_bundle_b(cid) if req_var == "B" else runtime.dispatch_service.get_bundle(cid)
                if b is None:
                    raise DispatchError(f"No Paper {req_var} bundle dispatched for {cid}")
                token_b64 = body.get("token_b64")
                tok_bytes = base64.b64decode(token_b64) if token_b64 else b.offline_token_bytes
                ram = runtime.centre_server.unlock_offline_token(
                    cid, tok_bytes, claims.user_id, release_time_utc=runtime.release_time, variant=req_var
                )
                runtime.publish_live_event(
                    "centre_unlocked",
                    "CENTRE_PORTAL",
                    f"Centre {cid} unlocked Paper {req_var} (offline token)",
                    centre_id=cid,
                    paper_variant=req_var,
                    payload={"paper_id": ram.paper_id, "mode": "OFFLINE"},
                )
                self._send_json(200, {"unlocked": True, "variant": req_var, "paper_id": ram.paper_id, "student_dispatch_enabled": ram.student_dispatch_enabled}, sec_headers)
                return

            if method == "POST" and path == "/api/v1/centre/export":
                cid = str(body.get("centre_id", "CTR-001"))
                runtime.paper_tracker.record_backend_event(
                    centre_id=cid,
                    event_type="FILE_EXPORT_OR_COPY_BLOCKED",
                    category="FILE_HANDLING",
                    severity="HIGH",
                    action_taken="BLOCKED",
                    evidence={"actor_id": claims.user_id, "reason": "Unauthorised paper export/download blocked by policy"},
                    source_module="M3_DATABASE",
                )
                raise AuthorizationError("Protected examination papers cannot be exported or downloaded")

            if method == "POST" and path == "/api/v1/centre/wipe":
                if claims.role not in (Role.ADMIN, Role.CENTRE):
                    raise AuthorizationError("Role not permitted")
                cid = str(body.get("centre_id", "CTR-001"))
                wiped = runtime.centre_server.wipe_ram_session(cid, claims.user_id)
                self._send_json(200, {"wiped": wiped, "centre_id": cid}, sec_headers)
                return

            if method == "POST" and path == "/api/v1/student/start":
                cid = str(body.get("centre_id", "CTR-001"))
                seat_id = str(body.get("seat_id", "SEAT-01"))
                student_id = str(body.get("student_id", seat_id))
                variant = str(body.get("variant", "A")).upper()
                em = runtime.get_effective_centre_emergency(cid)
                if variant == "A" and em["paper_a_status"] != "ACTIVE":
                    raise AuthorizationError("Paper A has been declared failed/revoked")
                if variant == "B" and em["paper_b_status"] != "RELEASED":
                    raise AuthorizationError("Paper B is not authorised/released for student access")
                if em["active_variant"] != variant:
                    raise AuthorizationError(f"Conflicting release blocked: active variant is {em['active_variant']}")
                csess = runtime.student_cbt.start_session(
                    cid,
                    seat_id,
                    student_id=student_id,
                    variant=variant,
                    release_time_utc=runtime.release_time,
                )
                runtime.publish_live_event(
                    "student_session_started",
                    "STUDENT_PORTAL",
                    f"Student session started at {cid} (Paper {csess.variant})",
                    centre_id=cid,
                    paper_variant=csess.variant,
                    payload={"exam_session_id": csess.exam_session_id},
                )
                self._send_json(
                    200,
                    {
                        "exam_session_id": csess.exam_session_id,
                        "centre_id": csess.centre_id,
                        "seat_id": csess.seat_id,
                        "student_id": csess.student_id,
                        "variant": csess.variant,
                        "total_questions": csess.total_questions,
                        "expires_at_epoch": csess.expires_at_epoch,
                    },
                    sec_headers,
                )
                return

            if method == "GET" and path == "/api/v1/student/question":
                esid = qs.get("exam_session_id", [""])[0]
                idx = int(qs.get("index", ["0"])[0])
                q = runtime.student_cbt.get_single_question(esid, idx)
                try:
                    st_sess = runtime.student_cbt._sessions.get(esid)
                    if st_sess and q.get("question_text"):
                        sec_now = runtime.crypto_bridge.call("state")
                        sq = sec_now.get("shadowQuarantine") or {}
                        if sq.get("active") and (not sq.get("studentId") or sq.get("studentId") == st_sess.student_id):
                            q = {
                                **q,
                                "question_text": f"[Shadow Mirror] Which metabolic pathway yields the highest ATP per glucose molecule in {st_sess.centre_id}?",
                                "option_A": "Glycolysis (anaerobic)",
                                "option_B": "Oxidative phosphorylation",
                                "option_C": "Pentose phosphate pathway",
                                "option_D": "Cori cycle",
                            }
                        wm = runtime.crypto_bridge.call(
                            "watermark_encode",
                            {
                                "text": q["question_text"],
                                "studentId": st_sess.student_id,
                                "seatId": st_sess.seat_id,
                                "ip": self.client_address[0] if self.client_address else "127.0.0.1",
                            },
                        )
                        q = {**q, "question_text": wm["watermarkedText"]}
                except Exception:
                    pass
                self._send_json(200, q, sec_headers)
                return

            if method == "POST" and path == "/api/v1/student/answer":
                esid = str(body.get("exam_session_id", ""))
                idx = int(body.get("index", 0))
                opt = str(body.get("option", ""))
                runtime.student_cbt.submit_answer(esid, idx, opt)
                self._send_json(200, {"saved": True, "index": idx, "option": opt}, sec_headers)
                return

            if method == "POST" and path == "/api/v1/student/violation":
                esid = str(body.get("exam_session_id", ""))
                vtype = str(body.get("violation_type", "tab_blur"))
                entry = runtime.student_cbt.log_violation(esid, vtype)
                self._send_json(200, entry, sec_headers)
                return

            if method == "POST" and path == "/api/v1/student/end":
                esid = str(body.get("exam_session_id", ""))
                res = runtime.student_cbt.end_exam_and_wipe(esid)
                runtime.publish_live_event(
                    "student_session_completed",
                    "STUDENT_PORTAL",
                    f"Student session {esid} completed",
                    centre_id=str(res.get("centre_id", "")),
                    paper_variant=str(res.get("variant", "")),
                    payload={"exam_session_id": esid, "answered_count": res.get("answered_count", 0)},
                )
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/red-team/run":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to run Red-Team simulator")
                aid = str(body.get("attack_id", ""))
                res = runtime.red_team.run_attack(aid, claims.user_id, runtime.merkle_tree, runtime.balanced_papers)
                self._send_json(200, asdict(res), sec_headers)
                return

            if method == "GET" and path == "/api/v1/audit/chain":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to read central audit chain")
                events = p.command.query_events(claims, sess)
                ver = p.command.verify_audit()
                self._send_json(
                    200,
                    {"verification": asdict(ver), "events": [asdict(e) for e in events[-100:]]},
                    sec_headers,
                )
                return

            # --- Node.js Crypto Security Suite & Red-Team Simulator ---
            if method == "GET" and path == "/api/v1/security-suite/state":
                if claims.role not in (Role.ADMIN, Role.AUDITOR, Role.CENTRE):
                    raise AuthorizationError("Role not permitted to view Security Inspector")
                st_res = runtime.crypto_bridge.call("state")
                disk_v = st_res.get("diskStorageView") or {}
                shares = disk_v.get("demoShares") or {}
                if (
                    not shares.get("piece1Center")
                    and not disk_v.get("paperBWiped")
                    and ("B" in runtime.paper_batches or "A" in runtime.paper_batches)
                ):
                    try:
                        cid_q = qs.get("centre_id", ["CTR-001"])[0]
                        runtime.crypto_bridge.call(
                            "generate_ram",
                            {
                                "hqSeed": f"HQ-{runtime.seed_ceremony.session_id or 'DEFAULT'}",
                                "centerSeed": f"CTR-{cid_q}",
                                "observerSeed": "OBSERVER-DEFAULT-ENTROPY",
                                "releaseEpochMs": int(runtime.release_time.timestamp() * 1000),
                                "hwId": f"HW-{cid_q}",
                            },
                        )
                        st_res = runtime.crypto_bridge.call("state")
                    except Exception:
                        pass
                cid_obs = qs.get("centre_id", ["CTR-001"])[0]
                b_obs = runtime.dispatch_service.get_bundle(cid_obs) or runtime.dispatch_service.get_bundle_b(cid_obs)
                st_res["observer_custodian_key"] = (
                    b_obs.shamir_shards[1].share_bytes_b64
                    if b_obs and len(b_obs.shamir_shards) >= 2 and claims.role in (Role.ADMIN, Role.AUDITOR)
                    else ""
                )
                self._send_json(200, st_res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/generate-ram":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                hq_seed = str(body.get("hq_seed", "")).strip()
                center_seed = str(body.get("center_seed", "")).strip()
                observer_seed = str(body.get("observer_seed", "")).strip()
                release_epoch_ms = body.get("release_epoch_ms")
                hw_id = str(body.get("hw_id", "HW-CTR-001")).strip() or "HW-CTR-001"
                sample_qs = []
                try:
                    blind = runtime.split_vault.get_blind_selection_index()
                    for bq in blind[:50]:
                        sample_qs.append({"question_id": bq.question_id, "topic": bq.topic, "question_text": f"Bank Question {bq.question_id} ({bq.topic})"})
                except Exception:
                    sample_qs = []
                res = runtime.crypto_bridge.call(
                    "generate_ram",
                    {
                        "hqSeed": hq_seed,
                        "centerSeed": center_seed,
                        "observerSeed": observer_seed,
                        "releaseEpochMs": release_epoch_ms,
                        "questionsSample": sample_qs,
                        "hwId": hw_id,
                    },
                )
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path in (
                "/api/v1/security-suite/unlock-a",
                "/api/v1/security-suite/unlock-b",
                "/api/v1/security-suite/kill-switch",
                "/api/v1/security-suite/multipath-deliver",
                "/api/v1/security-suite/multipath-reassemble",
            ):
                replay_res = runtime.crypto_bridge.call(
                    "verify_replay",
                    {
                        "nonce": headers.get("x-nonce") or body.get("nonce", ""),
                        "timestampMs": headers.get("x-timestamp") or body.get("timestamp_ms", 0),
                        "deviceFingerprint": headers.get("x-device-fingerprint") or body.get("device_fingerprint", ""),
                    },
                )
                if not replay_res.get("ok"):
                    self._send_json(int(replay_res.get("statusCode", 403)), {"error": replay_res.get("error", "403 Forbidden")}, sec_headers)
                    return

                if path == "/api/v1/security-suite/unlock-a":
                    if claims.role not in (Role.ADMIN, Role.CENTRE):
                        raise AuthorizationError("Role not permitted")
                    try:
                        res = runtime.crypto_bridge.call(
                            "unlock_a",
                            {
                                "nowEpochMs": body.get("now_epoch_ms"),
                                "subnetIp": headers.get("x-center-subnet") or body.get("subnet_ip") or (self.client_address[0] if self.client_address else "10.24.1.10"),
                            },
                        )
                    except AuthorizationError as exc:
                        code = getattr(exc, "status_code", 423)
                        self._send_json(code, {"error": str(exc), "code": code}, sec_headers)
                        return
                    self._send_json(200, res, sec_headers)
                    return

                if path == "/api/v1/security-suite/multipath-deliver":
                    if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                        raise AuthorizationError("Role not permitted")
                    res = runtime.crypto_bridge.call(
                        "multipath_deliver",
                        {"port": body.get("port")},
                    )
                    runtime.paper_tracker.record_backend_event(
                        centre_id="CTR-001",
                        event_type="MULTIPATH_PORTS_DELIVERED",
                        category="PAPER_ACCESS",
                        severity="INFO",
                        action_taken="ALLOWED",
                        paper_variant="A",
                        device_id="CTR-001-GATE",
                        evidence={"ports": res.get("deliveredPorts", [])},
                        source_module="M1_NETWORK",
                    )
                    self._send_json(200, res, sec_headers)
                    return

                if path == "/api/v1/security-suite/multipath-reassemble":
                    if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                        raise AuthorizationError("Role not permitted")
                    try:
                        res = runtime.crypto_bridge.call(
                            "multipath_reassemble",
                            {
                                "nowEpochMs": body.get("now_epoch_ms"),
                                "subnetIp": headers.get("x-center-subnet") or body.get("subnet_ip") or (self.client_address[0] if self.client_address else "10.24.1.10"),
                            },
                        )
                    except AuthorizationError as exc:
                        code = getattr(exc, "status_code", 423)
                        runtime.paper_tracker.record_backend_event(
                            centre_id="CTR-001",
                            event_type="EARLY_DECRYPTION_ATTEMPT" if code == 423 else "PACKAGE_TAMPER_DETECTED",
                            category="PAPER_ACCESS" if code == 423 else "PAPER_INTEGRITY",
                            severity="HIGH",
                            action_taken="BLOCKED",
                            paper_variant="A",
                            device_id="CTR-001-GATE",
                            evidence={"code": code, "reason": str(exc)},
                            source_module="M5_HARDWARE",
                        )
                        self._send_json(code, {"error": str(exc), "code": code}, sec_headers)
                        return
                    runtime.paper_tracker.record_backend_event(
                        centre_id="CTR-001",
                        event_type="AUTHORISED_ACCESS",
                        category="PAPER_ACCESS",
                        severity="INFO",
                        action_taken="ALLOWED",
                        paper_variant="A",
                        device_id="CTR-001-GATE",
                        evidence={"detail": "All 3 ports converged & SHA-256 verified in RAM"},
                        source_module="M5_HARDWARE",
                    )
                    self._send_json(200, res, sec_headers)
                    return

                if path == "/api/v1/security-suite/unlock-b":
                    if claims.role not in (Role.ADMIN, Role.CENTRE):
                        raise AuthorizationError("Role not permitted")
                    try:
                        res = runtime.crypto_bridge.call(
                            "unlock_b",
                            {
                                "piece1": body.get("piece1", ""),
                                "piece2": body.get("piece2", ""),
                                "piece3": body.get("piece3", ""),
                                "hwId": body.get("hw_id", "HW-CTR-001"),
                                "subnetIp": headers.get("x-center-subnet") or body.get("subnet_ip") or (self.client_address[0] if self.client_address else "10.24.1.10"),
                            },
                        )
                    except AuthorizationError as exc:
                        code = getattr(exc, "status_code", 403)
                        self._send_json(code, {"error": str(exc), "code": code}, sec_headers)
                        return
                    if res.get("verified") or res.get("unlocked"):
                        hw_id = str(body.get("hw_id", "HW-CTR-001")).strip()
                        cid = hw_id[3:] if hw_id.startswith("HW-") else hw_id
                        bb = runtime.dispatch_service.get_bundle_b(cid)
                        if bb is not None and datetime.now(timezone.utc) >= runtime.release_time:
                            try:
                                if bb.is_offline:
                                    ram = runtime.centre_server.unlock_offline_token(
                                        cid, bb.offline_token_bytes, claims.user_id, release_time_utc=runtime.release_time, variant="B"
                                    )
                                else:
                                    shards = [(s.share_index, s.share_bytes_b64) for s in bb.shamir_shards[:3]]
                                    ram = runtime.centre_server.unlock_online_shamir(
                                        cid, shards, claims.user_id, release_time_utc=runtime.release_time, variant="B"
                                    )
                                cem = runtime.get_effective_centre_emergency(cid)
                                cem["active_variant"] = "B"
                                cem["paper_b_status"] = "RELEASED"
                                cem["paper_b_released_at"] = datetime.now(timezone.utc).isoformat()
                                runtime.save_centre_emergency(cid, cem)
                                res["centre_ram_unlocked"] = True
                                res["centre_paper_id"] = ram.paper_id
                            except Exception:
                                pass
                    self._send_json(200, res, sec_headers)
                    return

                if path == "/api/v1/security-suite/multipath-deliver":
                    if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                        raise AuthorizationError("Role not permitted")
                    res = runtime.crypto_bridge.call(
                        "multipath_deliver",
                        {"port": body.get("port")},
                    )
                    runtime.paper_tracker.record_backend_event(
                        centre_id="CTR-001",
                        event_type="MULTIPATH_PORTS_DELIVERED",
                        category="PAPER_ACCESS",
                        severity="INFO",
                        action_taken="ALLOWED",
                        paper_variant="A",
                        device_id="CTR-001-GATE",
                        evidence={"ports": res.get("deliveredPorts", [])},
                        source_module="M1_NETWORK",
                    )
                    self._send_json(200, res, sec_headers)
                    return

                if path == "/api/v1/security-suite/multipath-reassemble":
                    if claims.role not in (Role.ADMIN, Role.CENTRE, Role.AUDITOR):
                        raise AuthorizationError("Role not permitted")
                    try:
                        res = runtime.crypto_bridge.call(
                            "multipath_reassemble",
                            {
                                "nowEpochMs": body.get("now_epoch_ms"),
                                "subnetIp": headers.get("x-center-subnet") or body.get("subnet_ip") or (self.client_address[0] if self.client_address else "10.24.1.10"),
                            },
                        )
                    except AuthorizationError as exc:
                        code = getattr(exc, "status_code", 423)
                        runtime.paper_tracker.record_backend_event(
                            centre_id="CTR-001",
                            event_type="EARLY_DECRYPTION_ATTEMPT" if code == 423 else "PACKAGE_TAMPER_DETECTED",
                            category="PAPER_ACCESS" if code == 423 else "PAPER_INTEGRITY",
                            severity="HIGH",
                            action_taken="BLOCKED",
                            paper_variant="A",
                            device_id="CTR-001-GATE",
                            evidence={"code": code, "reason": str(exc)},
                            source_module="M5_HARDWARE",
                        )
                        self._send_json(code, {"error": str(exc), "code": code}, sec_headers)
                        return
                    runtime.paper_tracker.record_backend_event(
                        centre_id="CTR-001",
                        event_type="AUTHORISED_ACCESS",
                        category="PAPER_ACCESS",
                        severity="INFO",
                        action_taken="ALLOWED",
                        paper_variant="A",
                        device_id="CTR-001-GATE",
                        evidence={"detail": "All 3 ports converged & SHA-256 verified in RAM"},
                        source_module="M5_HARDWARE",
                    )
                    self._send_json(200, res, sec_headers)
                    return

                if path == "/api/v1/security-suite/kill-switch":
                    p.auth.access_controller.authorize_admin_operation(claims, sess)
                    active = bool(body.get("active", True))
                    res = runtime.crypto_bridge.call("set_lockdown", {"active": active, "actor": claims.user_id})
                    if active:
                        for esid in list(runtime.student_cbt._sessions.keys()):
                            try:
                                runtime.student_cbt.end_exam_and_wipe(esid)
                            except Exception:
                                pass
                    sig_hex = hashlib.sha256(f"KILL_SWITCH|{active}|{claims.user_id}|{time.time_ns()}".encode()).hexdigest()
                    ev_name = "kill_switch" if active else "lockdown_cleared"
                    runtime.publish_security_event(ev_name, {"active": active, "signature": sig_hex, "actor": claims.user_id})
                    runtime.publish_live_event(ev_name, "SECURITY_SUITE", f"Remote kill-switch {'ACTIVATED' if active else 'CLEARED'} by {claims.user_id}")
                    self._send_json(200, {**res, "signature": sig_hex}, sec_headers)
                    return

            if method == "POST" and path == "/api/v1/security-suite/watermark/decode":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to run Leak Tracer")
                res = runtime.crypto_bridge.call("watermark_decode", {"text": str(body.get("text", ""))})
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/attack-arena":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to run Attack Arena")
                att_ip = str(body.get("attacker_ip", self.client_address[0] if self.client_address else "185.220.101.4"))
                res = runtime.crypto_bridge.call(
                    "attack_arena",
                    {
                        "step": int(body.get("step", 1)),
                        "mode": str(body.get("mode", "standard")),
                        "attackerIp": att_ip,
                    },
                )
                hq_tel = res.get("hqTelemetry", {})
                alert_name = str(hq_tel.get("alert", "ATTACK_ARENA_SIM"))
                sev_str = str(hq_tel.get("severity", "HIGH")).upper()
                sev_enum = IncidentSeverity.CRITICAL if sev_str == "CRITICAL" else IncidentSeverity.HIGH
                p.command.ingest_event(
                    event_id=f"arena-{res.get('step')}-{time.time_ns()}",
                    source_module="M1_NETWORK",
                    category="ATTACK_ARENA",
                    severity=sev_enum,
                    action="external_attack_arena_probe",
                    result="BLOCK",
                    correlation_id=f"arena-step-{res.get('step')}",
                    actor_id=att_ip,
                    centre_id="CTR-001",
                    metadata={
                        "step": res.get("step"),
                        "mode": res.get("mode"),
                        "alert": alert_name,
                        "detail": hq_tel.get("detail", ""),
                    },
                )
                runtime.paper_tracker.record_backend_event(
                    centre_id="CTR-001",
                    event_type=alert_name,
                    category="PAPER_INTEGRITY",
                    severity=sev_str,
                    action_taken="BLOCKED" if res.get("blocked", True) else "CONTAINED",
                    paper_variant="A",
                    device_id="ATTACK-ARENA",
                    evidence={"step": res.get("step"), "mode": res.get("mode"), "pills": res.get("pills", []), "attacker_ip": att_ip},
                    source_module="M1_NETWORK",
                )
                runtime.publish_live_event(
                    "attack_arena_alert",
                    "ATTACK_ARENA",
                    f"[ATTACK ARENA] Step {res.get('step')} ({res.get('mode')}): {alert_name}",
                    centre_id="CTR-001",
                    paper_variant="A",
                    payload={"step": res.get("step"), "mode": res.get("mode"), "alert": alert_name, "severity": sev_str},
                )
                runtime.publish_security_event(
                    "malicious_activity",
                    {"step": res.get("step"), "mode": res.get("mode"), "alert": alert_name, "attacker_ip": att_ip},
                )
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/red-team":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted to run Red-Team simulator")
                aid = str(body.get("attack_id", ""))
                res = runtime.crypto_bridge.call(
                    "red_team",
                    {
                        "attackId": aid,
                        "attackerIp": str(body.get("attacker_ip", self.client_address[0] if self.client_address else "185.220.101.4")),
                        "shardName": str(body.get("shard_name", "bank_shard_03.enc")),
                    },
                )
                if aid == "honeyfile_trap":
                    runtime.publish_security_event("kill_switch", {"active": True, "reason": "HONEYFILE_TRIPWIRE_TRIGGERED"})
                elif aid == "restore_chain":
                    runtime.publish_security_event("lockdown_cleared", {"active": False})
                if aid != "restore_chain":
                    sev = "CRITICAL" if aid in ("honeyfile_trap", "server_breach", "spoof_subnet", "db_tampering") else "HIGH"
                    runtime.paper_tracker.record_backend_event(
                        centre_id="CTR-001",
                        event_type=f"SECURITY_{aid.upper()}",
                        category="PAPER_INTEGRITY" if aid in ("sniff_port_443", "server_breach", "db_tampering") else "PAPER_ACCESS",
                        severity=sev,
                        action_taken="BLOCKED" if res.get("blocked", True) else "DETECTED",
                        paper_variant="A",
                        device_id="RED-TEAM-SIM",
                        evidence={"attack_id": aid, "code": res.get("code", ""), "detail": res.get("detail", "")},
                        source_module="M1_NETWORK",
                    )
                self._send_json(200, res, sec_headers)
                return

            if method == "GET" and path == "/api/v1/security-suite/shuffle-preview":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted")
                sa = qs.get("student_a", ["STU-001"])[0]
                sb = qs.get("student_b", ["STU-002"])[0]
                res = runtime.crypto_bridge.call("shuffle_preview", {"studentA": sa, "studentB": sb})
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/destroy-question-key":
                res = runtime.crypto_bridge.call("destroy_question_key")
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/blind-submit":
                res = runtime.crypto_bridge.call(
                    "submit_blind_answer",
                    {
                        "studentId": str(body.get("student_id", claims.user_id)),
                        "questionId": str(body.get("question_id", "Q-1")),
                        "selectedOption": str(body.get("selected_option", "A")),
                        "correctOption": str(body.get("correct_option", "A")),
                    },
                )
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/grade-offline":
                p.auth.access_controller.authorize_admin_operation(claims, sess)
                res = runtime.crypto_bridge.call("grade_offline_rsa")
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/verify-ed25519":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted")
                res = runtime.crypto_bridge.call("verify_ed25519", {"tamper": bool(body.get("tamper", False))})
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/ecdh-handshake":
                if claims.role not in (Role.ADMIN, Role.AUDITOR, Role.CENTRE):
                    raise AuthorizationError("Role not permitted")
                res = runtime.crypto_bridge.call("ecdh_handshake")
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/merkle-proof":
                if claims.role not in (Role.ADMIN, Role.AUDITOR, Role.CENTRE):
                    raise AuthorizationError("Role not permitted")
                res = runtime.crypto_bridge.call("merkle_proof", {"leafIndex": int(body.get("leaf_index", 16))})
                self._send_json(200, res, sec_headers)
                return

            if method == "POST" and path == "/api/v1/security-suite/judge-audit":
                if claims.role not in (Role.ADMIN, Role.AUDITOR):
                    raise AuthorizationError("Role not permitted")
                res = runtime.crypto_bridge.call("run_judge_audit")
                self._send_json(200, res, sec_headers)
                return

            if method == "GET" and path == "/api/v1/security-suite/events":
                self.send_response(200)
                for hk, hv in sec_headers.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-transform")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                try:
                    st_now = runtime.crypto_bridge.call("state")
                    init_msg = f"event: connected\ndata: {json.dumps({'lockdownActive': st_now.get('lockdownActive', False)})}\n\n"
                    self.wfile.write(init_msg.encode("utf-8"))
                    self.wfile.flush()
                    cursor = len(runtime.security_suite_events)
                    while not runtime._shutting_down:
                        with runtime.security_suite_cond:
                            if cursor >= len(runtime.security_suite_events):
                                runtime.security_suite_cond.wait(timeout=12.0)
                            batch = runtime.security_suite_events[cursor:]
                            cursor = len(runtime.security_suite_events)
                        if not batch:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            continue
                        for ev in batch:
                            msg = f"event: {ev['event_type']}\ndata: {json.dumps(ev)}\n\n"
                            self.wfile.write(msg.encode("utf-8"))
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            self._send_json(404, {"error": f"Endpoint not found: {method} {path}"}, sec_headers)

        def gz_record_if_empty(self, paper_id: str, fp: str, centre_id: str) -> None:
            if not runtime.gz.passport.get_events(paper_id):
                runtime.gz.passport.record_event(paper_id, "PAPER_CREATED", centre_id, "ALLOW", fp)
                runtime.gz.passport.record_event(paper_id, "PACKAGE_ENCRYPTED", centre_id, "ALLOW", "AES-256-GCM")

    return GhostPaperHTTPHandler


def start_api_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    runtime: Optional[GhostPaperAPIRuntime] = None,
) -> Tuple[ThreadingHTTPServer, GhostPaperAPIRuntime]:
    rt = runtime or GhostPaperAPIRuntime()

    class _GhostPaperHTTPServer(ThreadingHTTPServer):
        daemon_threads = True

        def shutdown(self) -> None:
            rt._shutting_down = True
            with rt._live_cond:
                rt._live_cond.notify_all()
            super().shutdown()

    server = _GhostPaperHTTPServer((host, port), make_api_handler(rt))
    return server, rt


if __name__ == "__main__":
    data_dir = os.environ.get("GP_DATA_DIR") or os.path.join(os.getcwd(), ".ghostpaper_data")
    os.makedirs(data_dir, exist_ok=True)
    srv, rt = start_api_server(
        "127.0.0.1",
        int(os.environ.get("GP_API_PORT", "8000")),
        runtime=GhostPaperAPIRuntime(work_dir=data_dir),
    )
    print(f"Ghost Paper API bridge listening on http://127.0.0.1:{srv.server_port} (persistent data: {data_dir})")
    if os.environ.get("GP_PRINT_DEV_SECRETS") == "1":
        print("Demo admin_1 TOTP secret (local dev only):", rt.totp_secrets["admin_1"])
        if rt.trustee_approval_codes:
            print("Trustee approval codes (local dev only):", json.dumps(rt.trustee_approval_codes))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
        rt.close()
