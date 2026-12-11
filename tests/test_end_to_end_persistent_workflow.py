"""End-to-end persistent workflow tests: CSV -> Vault -> Paper A/B -> 500 Dispatch -> Centre -> Student -> Restart."""

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import threading

from api.server import GhostPaperAPIRuntime, start_api_server
from auth_access import TOTPVerifier
from secure_workflow import (
    TrusteeSeedCeremony,
    generate_demo_biology_csv,
    parse_and_validate_csv,
)


def _http_json(url: str, method: str = "GET", body=None, token: str = ""):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=90) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestEndToEndPersistentWorkflow(unittest.TestCase):
    def test_01_malformed_csv_rejected_with_row_numbers(self) -> None:
        bad_csv = (
            "question_id,topic,setter_id,difficulty,marks,question_text,option_A,option_B,option_C,option_D,correct_option,explanation\n"
            "Q1,Cell Biology,SETTER-01,3,1,What is ATP?,A1,B1,C1,D1,A,Exp1\n"
            "Q1,Cell Biology,SETTER-01,9,2,What is ATP?,A2,B2,C2,D2,Z,Exp2\n"
        )
        _, rep = parse_and_validate_csv(bad_csv, enforce_standard_3000=True)
        self.assertFalse(rep.valid)
        self.assertGreaterEqual(rep.total_errors, 4)
        fields = {e["field"] for e in rep.errors}
        self.assertIn("question_id", fields)
        self.assertIn("question_text", fields)
        self.assertIn("difficulty", fields)
        self.assertIn("correct_option", fields)

    def test_02_complete_csv_to_student_workflow_and_backend_restart(self) -> None:
        with tempfile.TemporaryDirectory() as work_dir:
            # --- BOOT 1 ---
            rt1 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv1, rt1 = start_api_server("127.0.0.1", 0, runtime=rt1)
            th1 = threading.Thread(target=srv1.serve_forever, daemon=True)
            th1.start()
            base1 = f"http://127.0.0.1:{srv1.server_port}"

            try:
                # Admin login with MFA
                code_adm = TOTPVerifier.generate_code(rt1.totp_secrets["admin_1"])
                st, adm_login = _http_json(
                    f"{base1}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm},
                )
                self.assertEqual(st, 200)
                adm_tok = adm_login["access_token"]

                # 1-4. Upload real 3,000-question CSV, validate, encrypt, verify fingerprint
                csv_text = generate_demo_biology_csv()
                st, val_res = _http_json(
                    f"{base1}/api/v1/workflow/vault/validate",
                    "POST",
                    {"csv_text": csv_text, "enforce_standard_3000": True},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertTrue(val_res["valid"])
                self.assertEqual(val_res["count"], 3000)

                st, up_res = _http_json(
                    f"{base1}/api/v1/workflow/vault/upload",
                    "POST",
                    {"csv_text": csv_text, "filename": "bio_3000.csv", "enforce_standard_3000": True},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(up_res["status_banner"], "QUESTION BANK PROTECTED SUCCESSFULLY")
                self.assertEqual(up_res["total_questions"], 3000)
                self.assertEqual(up_res["verification_status"], "VERIFIED")
                vault_fp = up_res["vault_fingerprint"]
                self.assertEqual(len(vault_fp), 64)

                # 5. Complete 3-of-5 trustee commit-reveal ceremony (rejecting duplicate)
                st, wf0 = _http_json(f"{base1}/api/v1/workflow/status", "GET", token=adm_tok)
                self.assertEqual(st, 200)
                cer_sid = wf0["ceremony_status"]["session_id"]
                cer_nonce = wf0["ceremony_status"]["session_nonce"]

                for idx in (1, 2, 3):
                    uname = f"trustee_{idx}"
                    uid = f"u-tr-{idx}"
                    tcode = TOTPVerifier.generate_code(rt1.totp_secrets[uname])
                    st, tlog = _http_json(
                        f"{base1}/api/v1/auth/login",
                        "POST",
                        {"username": uname, "password": f"TrusteePass!{idx}0", "mfa_code": tcode},
                    )
                    self.assertEqual(st, 200)
                    ttok = tlog["access_token"]
                    sec_hex = f"{idx:032x}"
                    comm = TrusteeSeedCeremony.compute_commitment(cer_sid, cer_nonce, uid, sec_hex)
                    st, _ = _http_json(
                        f"{base1}/api/v1/workflow/ceremony/commit",
                        "POST",
                        {"commitment_hex": comm, "request_nonce": f"c-{idx}"},
                        ttok,
                    )
                    self.assertEqual(st, 200)
                    # Duplicate commitment from same trustee rejected
                    st_dup, _ = _http_json(
                        f"{base1}/api/v1/workflow/ceremony/commit",
                        "POST",
                        {"commitment_hex": comm, "request_nonce": f"c-dup-{idx}"},
                        ttok,
                    )
                    self.assertEqual(st_dup, 400)
                    st, _ = _http_json(
                        f"{base1}/api/v1/workflow/ceremony/reveal",
                        "POST",
                        {"secret_hex": sec_hex, "request_nonce": f"r-{idx}"},
                        ttok,
                    )
                    self.assertEqual(st, 200)

                st, lock_res = _http_json(f"{base1}/api/v1/workflow/ceremony/lock", "POST", {}, adm_tok)
                self.assertEqual(st, 200)
                self.assertTrue(lock_res["locked"])

                # 6-9. Create Paper A and Paper B for all 500 centres
                st, gen_a = _http_json(
                    f"{base1}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "A", "today_is_exam_day": True},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(gen_a["report"]["centre_count"], 500)
                self.assertEqual(gen_a["report"]["unique_paper_count"], 500)

                st, gen_b = _http_json(
                    f"{base1}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "B"},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(gen_b["report"]["centre_count"], 500)
                self.assertNotEqual(gen_a["merkle_root"], gen_b["merkle_root"])

                # Mandatory Independent Trustee Control Dispatch Gate for Paper A AND Paper B:
                # 0, 1, and 2 approvals must reject dispatch (403); Paper A alone cannot authorise Paper B; 3 distinct for BOTH unlocks dispatch
                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
                st_d0, _ = _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {}, adm_tok)
                self.assertEqual(st_d0, 403)

                for idx in (1, 2, 3):
                    uname = f"trustee_{idx}"
                    tcode = TOTPVerifier.generate_code(rt1.totp_secrets[uname])
                    st, tlog = _http_json(
                        f"{base1}/api/v1/auth/login",
                        "POST",
                        {"username": uname, "password": f"TrusteePass!{idx}0", "mfa_code": tcode},
                    )
                    self.assertEqual(st, 200)
                    ttok = tlog["access_token"]
                    st, _ = _http_json(
                        f"{base1}/api/v1/trustees/approve",
                        "POST",
                        {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "request_nonce": f"batch-a-{idx}"},
                        ttok,
                    )
                    self.assertEqual(st, 200)
                    if idx == 1:
                        st_dup_b, _ = _http_json(
                            f"{base1}/api/v1/trustees/approve",
                            "POST",
                            {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "request_nonce": "batch-a-dup"},
                            ttok,
                        )
                        self.assertIn(st_dup_b, (400, 403))
                        st_rep_b, _ = _http_json(
                            f"{base1}/api/v1/trustees/approve",
                            "POST",
                            {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "request_nonce": "batch-a-1"},
                            ttok,
                        )
                        self.assertEqual(st_rep_b, 403)
                    # Even after Paper A reaches 3/3, Paper B still lacks quorum -> dispatch blocked!
                    st_di, _ = _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {}, adm_tok)
                    self.assertEqual(st_di, 403)

                    st, _ = _http_json(
                        f"{base1}/api/v1/trustees/approve",
                        "POST",
                        {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "request_nonce": f"batch-b-{idx}"},
                        ttok,
                    )
                    self.assertEqual(st, 200)
                    if idx < 3:
                        st_di2, _ = _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {}, adm_tok)
                        self.assertEqual(st_di2, 403)

                # 10-13. Set future T (+3600s), verify early dispatch is blocked, then set T = -5s and dispatch 500 centres
                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": 3600}, adm_tok)
                st_early_disp, _ = _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {}, adm_tok)
                self.assertEqual(st_early_disp, 403)

                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
                st, disp_res = _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {"idempotency_key": "idem-1"}, adm_tok)
                self.assertEqual(st, 200)
                self.assertFalse(disp_res["idempotent_replay"])
                self.assertEqual(disp_res["total_dispatched"], 500)
                self.assertEqual(disp_res["online_count"], 400)
                self.assertEqual(disp_res["offline_count"], 100)

                # 19. Retry dispatch -> idempotent (0 new deliveries)
                st, disp_retry = _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {"idempotency_key": "idem-1"}, adm_tok)
                self.assertEqual(st, 200)
                self.assertTrue(disp_retry["idempotent_replay"])
                self.assertEqual(disp_retry["newly_dispatched"], 0)

                # 11. Cross-centre IDOR blocked for centre_1 (CTR-001 cannot access CTR-002)
                st, c1_login = _http_json(
                    f"{base1}/api/v1/auth/login",
                    "POST",
                    {"username": "centre_1", "password": "CentrePass!11"},
                )
                self.assertEqual(st, 200)
                c1_tok = c1_login["access_token"]
                st_idor, _ = _http_json(f"{base1}/api/v1/centre/status?centre_id=CTR-002", "GET", token=c1_tok)
                self.assertEqual(st_idor, 403)

                # Centre verification + early-release block test
                st, ver_res = _http_json(f"{base1}/api/v1/centre/verify", "POST", {"centre_id": "CTR-001"}, c1_tok)
                self.assertEqual(st, 200)
                self.assertEqual(ver_res["status_label"], "VERIFIED")

                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": 3600}, adm_tok)
                st_early_unlock, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online", "POST", {"centre_id": "CTR-001", "shard_indices": [1, 2, 3]}, c1_tok
                )
                self.assertEqual(st_early_unlock, 400)

                # 14-16. Release at T, unlock CTR-001, stream 1 question at a time, save answer
                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
                st, unlock_res = _http_json(
                    f"{base1}/api/v1/centre/unlock-online", "POST", {"centre_id": "CTR-001", "shard_indices": [1, 2, 3]}, c1_tok
                )
                self.assertEqual(st, 200)
                self.assertTrue(unlock_res["student_dispatch_enabled"])

                st, stu_start = _http_json(
                    f"{base1}/api/v1/student/start",
                    "POST",
                    {"centre_id": "CTR-001", "seat_id": "SEAT-01", "student_id": "STU-01", "variant": "A"},
                    c1_tok,
                )
                self.assertEqual(st, 200)
                esid = stu_start["exam_session_id"]

                # Verify trustee approvals on /api/v1/trustees/approve also survive backend restart
                for idx in (1, 2, 3):
                    uname = f"trustee_{idx}"
                    tcode = TOTPVerifier.generate_code(rt1.totp_secrets[uname])
                    st, tlog = _http_json(
                        f"{base1}/api/v1/auth/login",
                        "POST",
                        {"username": uname, "password": f"TrusteePass!{idx}0", "mfa_code": tcode},
                    )
                    self.assertEqual(st, 200)
                    st, app_res = _http_json(
                        f"{base1}/api/v1/trustees/approve",
                        "POST",
                        {"paper_id": "PAPER_A-CTR-001-v1"},
                        tlog["access_token"],
                    )
                    self.assertEqual(st, 200)
                st, tr_status1 = _http_json(
                    f"{base1}/api/v1/trustees/status?paper_id=PAPER_A-CTR-001-v1", "GET", token=adm_tok
                )
                self.assertEqual(st, 200)
                self.assertTrue(tr_status1["quorum_met"])
                self.assertEqual(tr_status1["current_approvals"], 3)

                st, q0 = _http_json(f"{base1}/api/v1/student/question?exam_session_id={esid}&index=0", "GET", token=c1_tok)
                self.assertEqual(st, 200)
                self.assertNotIn("correct_option", q0)
                self.assertNotIn("questions", q0)
                _http_json(f"{base1}/api/v1/student/answer", "POST", {"exam_session_id": esid, "index": 0, "option": "B"}, c1_tok)

                # --- Emergency Paper B Activation Workflow ---
                # Cannot authorise or release Paper B while Paper A is active
                st_conf, _ = _http_json(f"{base1}/api/v1/emergency/authorise-b", "POST", {"replacement_request_id": "FAKE"}, adm_tok)
                self.assertEqual(st_conf, 403)
                st_stu_b_early, _ = _http_json(
                    f"{base1}/api/v1/student/start",
                    "POST",
                    {"centre_id": "CTR-001", "seat_id": "SEAT-02", "student_id": "STU-02", "variant": "B"},
                    c1_tok,
                )
                self.assertEqual(st_stu_b_early, 403)

                # Declare Paper A failure -> Paper A locked, Paper B still locked until authorised + released
                st, fail_a = _http_json(
                    f"{base1}/api/v1/emergency/declare-a-failure",
                    "POST",
                    {"reason": "Confirmed Paper A integrity compromise"},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(fail_a["paper_a_status"], "FAILED")
                rep_id = fail_a["replacement_request_id"]

                st_unlock_a_blocked, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "shard_indices": [1, 2, 3], "variant": "A"},
                    c1_tok,
                )
                self.assertEqual(st_unlock_a_blocked, 403)

                st_rel_b_unauth, _ = _http_json(f"{base1}/api/v1/emergency/release-b", "POST", {}, adm_tok)
                self.assertEqual(st_rel_b_unauth, 403)

                # Authorise Paper B replacement (reject wrong request ID, accept valid, reject replay)
                st_bad_rep, _ = _http_json(f"{base1}/api/v1/emergency/authorise-b", "POST", {"replacement_request_id": "WRONG"}, adm_tok)
                self.assertEqual(st_bad_rep, 403)
                st, auth_b = _http_json(f"{base1}/api/v1/emergency/authorise-b", "POST", {"replacement_request_id": rep_id}, adm_tok)
                self.assertEqual(st, 200)
                self.assertEqual(auth_b["paper_b_status"], "AUTHORISED")
                st_rep_replay, _ = _http_json(f"{base1}/api/v1/emergency/authorise-b", "POST", {"replacement_request_id": rep_id}, adm_tok)
                self.assertEqual(st_rep_replay, 403)

                # Release Paper B at T, unlock CTR-001 Paper B, and stream Paper B question to student
                st, rel_b = _http_json(f"{base1}/api/v1/emergency/release-b", "POST", {}, adm_tok)
                self.assertEqual(st, 200)
                self.assertEqual(rel_b["active_variant"], "B")
                self.assertEqual(rel_b["paper_b_status"], "RELEASED")

                st, unlock_b = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "shard_indices": [1, 2, 3], "variant": "B"},
                    c1_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(unlock_b["variant"], "B")
                st, stu_b = _http_json(
                    f"{base1}/api/v1/student/start",
                    "POST",
                    {"centre_id": "CTR-001", "seat_id": "SEAT-03", "student_id": "STU-03", "variant": "B"},
                    c1_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(stu_b["variant"], "B")
            finally:
                srv1.shutdown()
                srv1.server_close()
                rt1.close()

            # --- 17-18. BACKEND RESTART ON SAME work_dir ---
            rt2 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv2, rt2 = start_api_server("127.0.0.1", 0, runtime=rt2)
            th2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            th2.start()
            base2 = f"http://127.0.0.1:{srv2.server_port}"
            try:
                code_adm2 = TOTPVerifier.generate_code(rt2.totp_secrets["admin_1"])
                st, adm2 = _http_json(
                    f"{base2}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm2},
                )
                self.assertEqual(st, 200)
                adm2_tok = adm2["access_token"]

                st, wf_after = _http_json(f"{base2}/api/v1/workflow/status", "GET", token=adm2_tok)
                self.assertEqual(st, 200)
                self.assertEqual(wf_after["vault_status"]["vault_fingerprint"], vault_fp)
                self.assertEqual(wf_after["vault_status"]["total_questions"], 3000)
                self.assertEqual(wf_after["batches"]["A"]["centre_count"], 500)
                self.assertEqual(wf_after["batches"]["B"]["centre_count"], 500)
                self.assertEqual(wf_after["dispatch_summary"]["total"], 500)
                self.assertEqual(wf_after["dispatch_summary"]["acknowledged"], 500)

                # Verify hash-chained audit history and trustee approvals survived restart
                st, audit_res = _http_json(f"{base2}/api/v1/audit/chain", "GET", token=adm2_tok)
                self.assertEqual(st, 200)
                self.assertTrue(audit_res["verification"]["chain_valid"])
                self.assertTrue(audit_res["verification"]["checkpoints_valid"])

                st, tr_status2 = _http_json(
                    f"{base2}/api/v1/trustees/status?paper_id=PAPER_A-CTR-001-v1", "GET", token=adm2_tok
                )
                self.assertEqual(st, 200)
                self.assertTrue(tr_status2["quorum_met"])
                self.assertEqual(tr_status2["current_approvals"], 3)
                self.assertEqual(sum(1 for t in tr_status2["trustees"] if t["signature_status"] == "VERIFIED"), 3)

                # Verify batch dispatch quorum survived restart
                self.assertTrue(wf_after["dispatch_quorum"]["quorum_met"])
                self.assertEqual(wf_after["dispatch_quorum"]["current"], 3)

                # Verify retry after restart is still idempotent
                st, disp_after_restart = _http_json(f"{base2}/api/v1/workflow/dispatch", "POST", {}, adm2_tok)
                self.assertEqual(st, 200)
                self.assertTrue(disp_after_restart["idempotent_replay"])
                self.assertEqual(disp_after_restart["newly_dispatched"], 0)

                # Verify invalid signature does not count
                old_scope_a = wf_after["dispatch_quorum"]["paper_a"]["scope_key"]
                rt2.gz.platform.trustee_crypto._signed_approvals[old_scope_a][0] = (
                    rt2.gz.platform.trustee_crypto._signed_approvals[old_scope_a][0].__class__(
                        paper_id=old_scope_a,
                        trustee_id="u-tr-1",
                        key_id="k-tr-1",
                        key_version="tr1-v1",
                        approved_at_iso="2026-01-01T00:00:00+00:00",
                        signature_b64="AAAA",
                    )
                )
                self.assertEqual(rt2.get_variant_quorum("A")["current"], 2)
                self.assertFalse(rt2.get_batch_dispatch_quorum()["quorum_met"])
                self.assertEqual(wf_after["emergency_state"]["active_variant"], "B")
                self.assertEqual(wf_after["emergency_state"]["paper_a_status"], "FAILED")
                self.assertEqual(wf_after["emergency_state"]["paper_b_status"], "RELEASED")
            finally:
                srv2.shutdown()
                srv2.server_close()
                rt2.close()


if __name__ == "__main__":
    unittest.main()
