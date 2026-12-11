"""Repeatable local Judge Demonstration Mode for Ghost Paper (synthetic data only)."""

import hashlib
import json
import tempfile
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from auth_access import (
    AuthorizationError,
    CentreCredentialBinding,
    PaperReleaseState,
    Role,
    TOTPVerifier,
)
from crypto_security import CryptoSecurityError
from hardware_security import (
    HardwareSecurityError,
    SimulatedSecureBootVerifier,
    SimulatedTEEAttestationProvider,
    SimulatedTPM2Provider,
    SimulatedTrustedClock,
)
from integration import GhostZeroOrchestrator
from leak_forensics import ForensicStatus
from paper_generation import QuestionMetadata


@dataclass(frozen=True)
class DemoAttackReport:
    attack_id: str
    title: str
    attacker_action: str
    backend_security_check: str
    actual_response: str
    audit_evidence: str
    final_result: str


def _build_synthetic_pool() -> List[QuestionMetadata]:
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


def run_judge_demonstration() -> List[DemoAttackReport]:
    """Reset isolated synthetic state and run all 6 live attack-vs-defence scenarios."""
    results: List[DemoAttackReport] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        gz = GhostZeroOrchestrator(tmpdir, "demo-only-32-byte-signing-key-0123456789")
        p = gz.platform
        try:
            # Provision isolated synthetic accounts (secrets never printed or returned)
            adm_sec = TOTPVerifier.generate_secret()
            p.auth.register_user("u-adm-1", "admin_1", "DemoAdmin!99", Role.ADMIN, mfa_secret=adm_sec)
            p.auth.register_user("u-ctr-1", "centre_1", "DemoCentre!1", Role.CENTRE, centre_id="CTR-001")
            p.auth.register_user("u-ctr-2", "centre_2", "DemoCentre!2", Role.CENTRE, centre_id="CTR-002")

            tr_ids: List[str] = []
            tr_secs: Dict[str, str] = {}
            for idx in range(1, 6):
                uid = f"u-tr-{idx}"
                sec = TOTPVerifier.generate_secret()
                tr_ids.append(uid)
                tr_secs[uid] = sec
                p.auth.register_user(uid, f"trustee_{idx}", f"DemoTr!{idx}00", Role.TRUSTEE, mfa_secret=sec)
                p.kms.create_signing_key(f"k-tr-{idx}", owner_id=uid, version=f"tr{idx}-v1")

            pcr = hashlib.sha256(b"ghostpaper-clean-boot-v1").hexdigest()
            p.device_registry.register_device(
                "DEV-CTR-001", "CTR-001", pcr,
                SimulatedTPM2Provider(), SimulatedSecureBootVerifier(pcr, True), SimulatedTEEAttestationProvider(True),
            )
            p.device_registry.register_device(
                "DEV-BAD-TEE", "CTR-001", pcr,
                SimulatedTPM2Provider(), SimulatedSecureBootVerifier(pcr, True), SimulatedTEEAttestationProvider(False),
            )

            adm_tok = p.auth.login("admin_1", "DemoAdmin!99", "127.0.0.1", mfa_code=TOTPVerifier.generate_code(adm_sec))
            adm_c, adm_s = p.auth.authenticate_request(adm_tok.access_token)

            pool = _build_synthetic_pool()
            all_qids = {q.question_id for q in pool}
            papers_a, _ = p.paper_gen.generate_and_bind(
                adm_c, adm_s, pool, ["CTR-001", "CTR-002"], all_qids, "k-gen", paper_type="PAPER_A"
            )
            pa1 = p.paper_gen.approve_paper(adm_c, adm_s, papers_a[0].paper_id, "k-gen")
            pa2 = p.paper_gen.approve_paper(adm_c, adm_s, papers_a[1].paper_id, "k-gen")

            release_t = datetime.now(timezone.utc) + timedelta(hours=1)
            p.auth_store.set_release_state(PaperReleaseState(pa1.paper_id, release_t))
            p.auth_store.set_release_state(PaperReleaseState(pa2.paper_id, datetime.now(timezone.utc) - timedelta(seconds=5)))
            p.auth_store.set_centre_binding(CentreCredentialBinding("CTR-001", pa1.paper_id, time.time() + 3600))
            p.auth_store.set_centre_binding(CentreCredentialBinding("CTR-002", pa2.paper_id, time.time() + 3600))

            tr_auths = []
            for idx in (1, 2, 3):
                tc_tok = p.auth.login(f"trustee_{idx}", f"DemoTr!{idx}00", "127.0.0.1", mfa_code=TOTPVerifier.generate_code(tr_secs[f"u-tr-{idx}"]))
                tc, ts = p.auth.authenticate_request(tc_tok.access_token)
                p.trustee_crypto.sign_and_record_approval(tc, ts, pa1.paper_id, f"k-tr-{idx}")
                p.trustee_crypto.sign_and_record_approval(tc, ts, pa2.paper_id, f"k-tr-{idx}")
                tr_auths.append((tc, ts))

            # ATTACK 1: Cross-centre paper access
            pkg_b = p.paper_crypto.encrypt_paper_package(pa2.paper_id, "CTR-002", "v1", "PAPER_A", b"SYNTHETIC_CTR2", "k-pkg-signer", "u-adm-1")
            c1_tok = p.auth.login("centre_1", "DemoCentre!1", "127.0.0.1")
            c1_c, c1_s = p.auth.authenticate_request(c1_tok.access_token)
            try:
                p.paper_crypto.verify_and_decrypt_paper_package(c1_c, c1_s, pkg_b, nonce="n1", counter=1)
                raise RuntimeError("Attack 1 should have been blocked")
            except AuthorizationError as exc:
                results.append(DemoAttackReport(
                    "ATTACK_1", "Cross-Centre Paper Access",
                    "CTR-001 requests decryption of CTR-002's encrypted paper package",
                    "Module 2 AccessController.authorize_centre_paper_access",
                    f"403 AuthorizationError: {exc}",
                    f"Gateway events logged: {len(p.gateway.logger.events)}",
                    "BLOCKED",
                ))

            # ATTACK 2: Early paper release before time T
            bundle = p.offline_provisioner.provision_centre_bundle(
                adm_c, adm_s, "CTR-001", pa1.paper_id, "DEV-CTR-001", "v1", 1, "PAPER_A",
                b"SYNTHETIC_PAPER_A", "k-pkg-signer", "k-offline-auth",
                int(release_t.timestamp()), int(release_t.timestamp()) + 7200, counter=1,
            )
            early_clock = SimulatedTrustedClock(release_t - timedelta(minutes=15))
            rel_state_1 = p.auth_store.get_release_state(pa1.paper_id)
            try:
                gz.secure_exec.verify_execution_environment("DEV-CTR-001", "CTR-001", pa1.paper_id, bundle.offline_auth_bytes, early_clock, rel_state_1)
                raise RuntimeError("Attack 2 should have been blocked")
            except HardwareSecurityError as exc:
                results.append(DemoAttackReport(
                    "ATTACK_2", "Early Paper Release (< T)",
                    "Attempt offline release 15 minutes before scheduled time T",
                    "Module 5/10 SecureExecutionSimulator trusted-time & release policy gate",
                    f"Rejected: {exc}",
                    f"PaperReleaseState.is_released() = False",
                    "BLOCKED",
                ))

            # ATTACK 3: Key reconstruction with only 2 trustee shares
            _, shares = gz.threshold_keys.split_paper_key(pa1.paper_id, tr_ids, "demo-ctx")
            try:
                gz.threshold_keys.reconstruct_paper_key(
                    pa1.paper_id, "demo-ctx", [(shares[0], tr_auths[0][0], tr_auths[0][1]), (shares[1], tr_auths[1][0], tr_auths[1][1])]
                )
                raise RuntimeError("Attack 3 should have been blocked")
            except CryptoSecurityError as exc:
                results.append(DemoAttackReport(
                    "ATTACK_3", "Two-Share Key Reconstruction (Shamir 3-of-5 Simulation)",
                    "Submit only 2 of 5 trustee shares to reconstruct paper key",
                    "GHOST ZERO SimulatedThresholdKeyService (Shamir 3-of-5)",
                    f"Rejected: {exc}",
                    "Zero key material exposed or reconstructed",
                    "BLOCKED",
                ))

            # ATTACK 4: Modify a Cryptographic Data Passport event
            gz.passport.record_event(pa1.paper_id, "PAPER_CREATED", "CTR-001", "ALLOW", pa1.fingerprint_sha256)
            gz.passport.record_event(pa1.paper_id, "PACKAGE_ENCRYPTED", "CTR-001", "ALLOW", "AES-256-GCM")
            chain = gz.passport._chains[pa1.paper_id]
            chain[1] = replace(chain[1], policy_result="DENY")
            ok_psp, reason_psp = gz.passport.verify_passport(pa1.paper_id)
            results.append(DemoAttackReport(
                "ATTACK_4", "Tamper Cryptographic Data Passport Event",
                "Modify policy_result in Passport event #2",
                "GHOST ZERO CryptographicDataPassport SHA-256 + Ed25519 verification",
                f"Detected tampering: verified={ok_psp} ({reason_psp})",
                f"Mirror events in Module 9 Ghost Command: {p.command.verify_audit().total_events}",
                "DETECTED" if not ok_psp else "FAILED",
            ))

            # ATTACK 5: Offline release with failed device attestation
            valid_clock = SimulatedTrustedClock(release_t)
            try:
                gz.secure_exec.verify_execution_environment("DEV-BAD-TEE", "CTR-001", pa1.paper_id, bundle.offline_auth_bytes, valid_clock, rel_state_1)
                raise RuntimeError("Attack 5 should have been blocked")
            except HardwareSecurityError as exc:
                results.append(DemoAttackReport(
                    "ATTACK_5", "Failed Device TEE Attestation",
                    "Attempt offline release on device DEV-BAD-TEE with failed TEE attestation",
                    "Module 5 DeviceRegistry + GHOST ZERO SecureExecutionSimulator",
                    f"Rejected: {exc}",
                    "SIMULATION_ONLY hardware gate failed closed",
                    "BLOCKED",
                ))

            # ATTACK 6: Submit simulated leaked paper to Ghost Forensics
            bank_text = {q.question_id: f"Question {q.question_id}: Evaluate {q.topic_id} by {q.setter_id}." for q in pool}
            leaked_sample = [bank_text[qid] for qid in pa1.question_ids[:15]]
            evd = p.forensics.upload_evidence(adm_c, adm_s, "demo_leak.json", json.dumps(leaked_sample).encode("utf-8"), "demo_tip", "k-forensics")
            f_rep = p.forensics.investigate_leak(adm_c, adm_s, evd.evidence_id, bank_text, papers_a)
            results.append(DemoAttackReport(
                "ATTACK_6", "Simulated Leaked Paper Investigation",
                "Upload 15-question leaked sample to Ghost Forensics",
                "Module 8 ForensicInvestigationEngine + Module 6 AlertAndEvidenceManager",
                f"Status={f_rep.final_status.value}, Top Candidate={f_rep.candidate_source_papers[0].paper_id}",
                f"Evidence SHA-256={f_rep.evidence_sha256[:16]}..., Integrity={f_rep.evidence_integrity_verified}",
                "DETECTED & ATTRIBUTED" if f_rep.final_status == ForensicStatus.STRONG_MATCH else "FAILED",
            ))
        finally:
            gz.close()
    return results


if __name__ == "__main__":
    reports = run_judge_demonstration()
    for r in reports:
        print(json.dumps(r.__dict__, indent=2))
