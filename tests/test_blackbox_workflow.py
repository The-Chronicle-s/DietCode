"""Tests for BLACK BOX workflow: CSV formats, Paper B advance generation, Paper A backend restrictions, and Centre Distribution status."""

import json
import os
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from api.server import GhostPaperAPIRuntime, start_api_server
from auth_access import TOTPVerifier
from secure_workflow import generate_demo_biology_csv


def _http_json(url: str, method: str = "GET", payload: dict | None = None, token: str | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestBlackBoxWorkflow(unittest.TestCase):
    def test_blackbox_paper_a_restrictions_paper_b_advance_and_distribution(self) -> None:
        os.environ["GP_DEV_BYPASS_LOGIN"] = "1"
        with tempfile.TemporaryDirectory() as tmpdir:
            rt = GhostPaperAPIRuntime(work_dir=tmpdir)
            srv, rt = start_api_server("127.0.0.1", 0, runtime=rt)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            port = srv.server_address[1]
            base = f"http://127.0.0.1:{port}"
            try:
                adm_code = TOTPVerifier.generate_code(rt.totp_secrets["admin_1"])
                st, adm_login = _http_json(
                    f"{base}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": adm_code},
                )
                self.assertEqual(st, 200)
                adm_tok = adm_login["access_token"]

                # 1. Upload valid simple 3000-question CSV
                st, up_res = _http_json(
                    f"{base}/api/v1/workflow/vault/upload",
                    "POST",
                    {"csv_text": generate_demo_biology_csv(), "filename": "simple_3000.csv", "enforce_standard_3000": True},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(up_res["verification_status"], "VERIFIED")
                self.assertEqual(up_res["total_questions"], 3000)

                # 2. Lock 3-of-5 trustee seed ceremony
                st, _ = _http_json(f"{base}/api/v1/workflow/demo-ceremony", "POST", {}, adm_tok)
                self.assertEqual(st, 200)

                # 3. Set exam schedule to tomorrow (+86400s): Paper B must succeed in advance, Paper A must be blocked
                st, _ = _http_json(f"{base}/api/v1/workflow/release-time", "POST", {"offset_seconds": 86400}, adm_tok)
                self.assertEqual(st, 200)

                st, gen_b = _http_json(
                    f"{base}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "B"},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(gen_b["variant"], "B")

                # Paper A blocked when today_is_exam_day is false
                st, err_unconf = _http_json(
                    f"{base}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "A", "today_is_exam_day": False},
                    adm_tok,
                )
                self.assertEqual(st, 403)
                self.assertIn("TODAY IS EXAM DAY", err_unconf["error"])

                # Paper A STILL blocked when today_is_exam_day=true because schedule is tomorrow
                st, err_sched = _http_json(
                    f"{base}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "A", "today_is_exam_day": True},
                    adm_tok,
                )
                self.assertEqual(st, 403)
                self.assertIn("examination day", err_sched["error"].lower())

                # 4. Move schedule to exam day (release time -5s), confirm today_is_exam_day=true -> Paper A succeeds
                st, _ = _http_json(f"{base}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
                self.assertEqual(st, 200)

                st, gen_a = _http_json(
                    f"{base}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "A", "today_is_exam_day": True},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(gen_a["variant"], "A")

                # 5. Duplicate Paper A generation must be blocked
                st, dup_a = _http_json(
                    f"{base}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "A", "today_is_exam_day": True},
                    adm_tok,
                )
                self.assertEqual(st, 400)
                self.assertIn("already been generated", dup_a["error"])

                # 6. Test unique backend-verified trustee approval codes, invalid/duplicate rejection, and regeneration invalidation
                st_bad, _ = _http_json(
                    f"{base}/api/v1/trustees/approve",
                    "POST",
                    {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "approval_code": "INVALID-CODE"},
                    adm_tok,
                )
                self.assertEqual(st_bad, 403)

                for idx in (1, 2, 3):
                    uid = f"u-tr-{idx}"
                    code = rt.trustee_approval_codes[uid]
                    st_b, res_b = _http_json(
                        f"{base}/api/v1/trustees/approve",
                        "POST",
                        {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "approval_code": code},
                        adm_tok,
                    )
                    self.assertEqual(st_b, 200)
                    self.assertEqual(res_b["trustee_id"], uid)
                    self.assertEqual(res_b["current_approvals"], idx)

                # Reused / duplicate approval code must be rejected
                st_dup_code, _ = _http_json(
                    f"{base}/api/v1/trustees/approve",
                    "POST",
                    {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "approval_code": rt.trustee_approval_codes["u-tr-1"]},
                    adm_tok,
                )
                self.assertEqual(st_dup_code, 403)

                # Dispatch of Paper A must fail when Paper A has 0/3; Paper B (with 3/3) can be dispatched first!
                st_disp_blocked, _ = _http_json(f"{base}/api/v1/workflow/dispatch", "POST", {"variant": "A"}, adm_tok)
                self.assertEqual(st_disp_blocked, 403)
                st_disp_b, disp_b = _http_json(f"{base}/api/v1/workflow/dispatch", "POST", {"variant": "B"}, adm_tok)
                self.assertEqual(st_disp_b, 200)
                self.assertEqual(disp_b["total_dispatched"], 500)

                # Centre status and verification must reflect Paper B immediately even before Paper A is dispatched
                st_cs_b, cs_b = _http_json(f"{base}/api/v1/centre/status?centre_id=CTR-001", "GET", token=adm_tok)
                self.assertEqual(st_cs_b, 200)
                self.assertTrue(cs_b["dispatched"])
                self.assertTrue(cs_b["paper_b_dispatched"])
                self.assertFalse(cs_b["paper_a_dispatched"])
                self.assertTrue(bool(cs_b["paper_b_id"]))

                st_ver_b, ver_b = _http_json(f"{base}/api/v1/centre/verify", "POST", {"centre_id": "CTR-001"}, adm_tok)
                self.assertEqual(st_ver_b, 200)
                self.assertTrue(ver_b["paper_b_verified"])
                self.assertEqual(ver_b["status_label"], "VERIFIED")

                # Regenerating Paper B must invalidate its previous approvals
                st_regen_b, _ = _http_json(
                    f"{base}/api/v1/workflow/generate",
                    "POST",
                    {"centre_count": 500, "variant": "B"},
                    adm_tok,
                )
                self.assertEqual(st_regen_b, 200)
                st_ts_b, ts_b = _http_json(f"{base}/api/v1/trustees/status?variant=B", "GET", token=adm_tok)
                self.assertEqual(st_ts_b, 200)
                self.assertEqual(ts_b["current_approvals"], 0)
                self.assertEqual(len(ts_b["trustees"]), 5)
                # Ensure approval codes are never exposed in status response
                ts_dump = json.dumps(ts_b)
                for uid, code in rt.trustee_approval_codes.items():
                    self.assertNotIn(code, ts_dump)

                # Re-approve Paper B (3 distinct) and approve Paper A (3 distinct) using unique codes
                for idx in (1, 2, 3):
                    uid = f"u-tr-{idx}"
                    code = rt.trustee_approval_codes[uid]
                    st_a, _ = _http_json(
                        f"{base}/api/v1/trustees/approve",
                        "POST",
                        {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "approval_code": code},
                        adm_tok,
                    )
                    st_b, _ = _http_json(
                        f"{base}/api/v1/trustees/approve",
                        "POST",
                        {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "approval_code": code},
                        adm_tok,
                    )
                    self.assertEqual(st_a, 200)
                    self.assertEqual(st_b, 200)

                st, disp = _http_json(f"{base}/api/v1/workflow/dispatch", "POST", {}, adm_tok)
                self.assertEqual(st, 200)
                self.assertEqual(disp["total_dispatched"], 500)

                st, ver = _http_json(f"{base}/api/v1/centre/verify", "POST", {"centre_id": "CTR-001"}, adm_tok)
                self.assertEqual(st, 200)
                self.assertTrue(ver["paper_a_verified"])
                self.assertTrue(ver["paper_b_verified"])

                st, wf = _http_json(f"{base}/api/v1/workflow/status", "GET", token=adm_tok)
                self.assertEqual(st, 200)
                self.assertTrue(wf["paper_a_policy"]["generated"])
                self.assertTrue(wf["dispatch_quorum"]["paper_a"]["quorum_met"])
                self.assertTrue(wf["dispatch_quorum"]["paper_b"]["quorum_met"])
                self.assertEqual(wf["dispatch_summary"]["total"], 500)
                self.assertEqual(wf["dispatch_summary"]["verified"], 1)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
