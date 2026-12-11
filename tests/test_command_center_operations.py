"""Command Center (Live Examination Operations) & per-centre emergency Paper B tests."""

import base64
import json
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from api.server import GhostPaperAPIRuntime, start_api_server
from auth_access import TOTPVerifier
from secure_workflow import TrusteeSeedCeremony, generate_demo_biology_csv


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


class TestCommandCenterOperations(unittest.TestCase):
    def _setup_dispatched_exam(self, base_url: str, rt: GhostPaperAPIRuntime) -> str:
        code_adm = TOTPVerifier.generate_code(rt.totp_secrets["admin_1"])
        st, adm_login = _http_json(
            f"{base_url}/api/v1/auth/login",
            "POST",
            {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm},
        )
        self.assertEqual(st, 200)
        adm_tok = adm_login["access_token"]

        csv_text = generate_demo_biology_csv()
        st, up_res = _http_json(
            f"{base_url}/api/v1/workflow/vault/upload",
            "POST",
            {"csv_text": csv_text, "filename": "bio_3000.csv", "enforce_standard_3000": True},
            adm_tok,
        )
        self.assertEqual(st, 200)
        self.assertEqual(up_res["total_questions"], 3000)

        # Seed ceremony
        st, wf0 = _http_json(f"{base_url}/api/v1/workflow/status", "GET", token=adm_tok)
        self.assertEqual(st, 200)
        cer_sid = wf0["ceremony_status"]["session_id"]
        cer_nonce = wf0["ceremony_status"]["session_nonce"]

        trustee_tokens = {}
        for idx in (1, 2, 3):
            uname = f"trustee_{idx}"
            uid = f"u-tr-{idx}"
            tcode = TOTPVerifier.generate_code(rt.totp_secrets[uname])
            st, tlog = _http_json(
                f"{base_url}/api/v1/auth/login",
                "POST",
                {"username": uname, "password": f"TrusteePass!{idx}0", "mfa_code": tcode},
            )
            self.assertEqual(st, 200)
            ttok = tlog["access_token"]
            trustee_tokens[idx] = ttok
            sec_hex = f"{idx:032x}"
            comm = TrusteeSeedCeremony.compute_commitment(cer_sid, cer_nonce, uid, sec_hex)
            st, _ = _http_json(
                f"{base_url}/api/v1/workflow/ceremony/commit",
                "POST",
                {"commitment_hex": comm, "request_nonce": f"cc-c-{idx}"},
                ttok,
            )
            self.assertEqual(st, 200)
            st, _ = _http_json(
                f"{base_url}/api/v1/workflow/ceremony/reveal",
                "POST",
                {"secret_hex": sec_hex, "request_nonce": f"cc-r-{idx}"},
                ttok,
            )
            self.assertEqual(st, 200)

        st, lock_res = _http_json(f"{base_url}/api/v1/workflow/ceremony/lock", "POST", {}, adm_tok)
        self.assertEqual(st, 200)
        self.assertTrue(lock_res["locked"])

        st, _ = _http_json(f"{base_url}/api/v1/workflow/generate", "POST", {"centre_count": 500, "variant": "A", "today_is_exam_day": True}, adm_tok)
        self.assertEqual(st, 200)
        st, _ = _http_json(f"{base_url}/api/v1/workflow/generate", "POST", {"centre_count": 500, "variant": "B"}, adm_tok)
        self.assertEqual(st, 200)

        for idx in (1, 2, 3):
            ttok = trustee_tokens[idx]
            st, _ = _http_json(
                f"{base_url}/api/v1/trustees/approve",
                "POST",
                {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "request_nonce": f"cc-a-{idx}"},
                ttok,
            )
            self.assertEqual(st, 200)
            st, _ = _http_json(
                f"{base_url}/api/v1/trustees/approve",
                "POST",
                {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "request_nonce": f"cc-b-{idx}"},
                ttok,
            )
            self.assertEqual(st, 200)

        _http_json(f"{base_url}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
        st, disp_res = _http_json(f"{base_url}/api/v1/workflow/dispatch", "POST", {"idempotency_key": "cc-disp-1"}, adm_tok)
        self.assertEqual(st, 200)
        self.assertEqual(disp_res["total_dispatched"], 500)
        return adm_tok

    def test_command_center_live_telemetry_emergency_paper_b_and_restart(self) -> None:
        with tempfile.TemporaryDirectory() as work_dir:
            rt1 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv1, rt1 = start_api_server("127.0.0.1", 0, runtime=rt1)
            th1 = threading.Thread(target=srv1.serve_forever, daemon=True)
            th1.start()
            base1 = f"http://127.0.0.1:{srv1.server_port}"

            try:
                adm_tok = self._setup_dispatched_exam(base1, rt1)

                # 1 & 2. Command overview reflects real dispatched centres, offline count, timeline milestones
                st, ov = _http_json(f"{base1}/api/v1/command/overview", "GET", None, adm_tok)
                self.assertEqual(st, 200)
                ops = ov["operations"]
                self.assertEqual(ops["total_centres"], 500)
                self.assertEqual(ops["online_centres"], 400)
                self.assertEqual(ops["offline_centres"], 100)
                self.assertTrue(ops["transport_simulation"])
                self.assertIn(ops["paper_a_status"], ("ACTIVE", "DISPATCHED", "READY"))
                self.assertIn(ops["paper_b_status"], ("STANDBY", "DISPATCHED", "READY"))
                self.assertGreaterEqual(len(ov["lifecycle_timeline"]), 8)

                # 11. Centre monitoring search & offline filter
                st, c_off = _http_json(f"{base1}/api/v1/command/centres?offset=0&limit=10&filter=offline", "GET", None, adm_tok)
                self.assertEqual(st, 200)
                self.assertEqual(c_off["total"], 100)
                self.assertEqual(len(c_off["centres"]), 10)
                for row in c_off["centres"]:
                    self.assertEqual(row["mode"], "OFFLINE")

                st, c_042 = _http_json(f"{base1}/api/v1/command/centres?search=CTR-042", "GET", None, adm_tok)
                self.assertEqual(st, 200)
                self.assertEqual(c_042["total"], 1)
                self.assertEqual(c_042["centres"][0]["centre_id"], "CTR-042")

                # 4. Unauthorised Paper B activation before incident/authorisation must be rejected
                st_unauth, _ = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/activate-b",
                    "POST",
                    {},
                    adm_tok,
                )
                self.assertEqual(st_unauth, 403)

                # 3. Report Paper A incident at CTR-042 -> CTR-042 fails, CTR-001 unaffected
                st, inc_res = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/report-incident",
                    "POST",
                    {"reason": "Confirmed Paper A integrity alert at CTR-042"},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(inc_res["paper_a_status"], "FAILED")
                self.assertEqual(inc_res["paper_b_status"], "REQUESTED")
                req_id = inc_res["replacement_request_id"]
                self.assertTrue(req_id)

                # CTR-042 cannot unlock Paper A anymore
                st_unlock_a, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-042", "variant": "A"},
                    adm_tok,
                )
                self.assertEqual(st_unlock_a, 403)

                # CTR-001 is unaffected and can still unlock Paper A
                st_c1, res_c1 = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "variant": "A"},
                    adm_tok,
                )
                self.assertEqual(st_c1, 200)
                self.assertEqual(res_c1["variant"], "A")

                # 5. Authorise signed one-time Paper B replacement for CTR-042
                st, auth_b = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/authorise-b",
                    "POST",
                    {"activation_request_id": req_id},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(auth_b["paper_b_status"], "AUTHORISED")
                self.assertIn("sms_notification_ref", auth_b)
                # 8. No encryption keys or plaintext in response or SMS ref
                auth_dump = json.dumps(auth_b)
                self.assertNotIn("PRIVATE KEY", auth_dump)
                self.assertNotIn("What is", auth_dump)

                # 6. Wrong-centre activation rejected (CTR-001 was not authorised for Paper B)
                st_wrong, _ = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-001/activate-b",
                    "POST",
                    {},
                    adm_tok,
                )
                self.assertEqual(st_wrong, 403)

                # 7. Tampered signature in persisted emergency state must be rejected on activate-b
                em_42 = rt1.get_effective_centre_emergency("CTR-042")
                em_42["activation_signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
                rt1.save_centre_emergency("CTR-042", em_42)
                st_bad_sig, _ = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/activate-b",
                    "POST",
                    {},
                    adm_tok,
                )
                self.assertEqual(st_bad_sig, 403)

                # Re-authorise validly and activate Paper B at CTR-042
                st, _ = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/authorise-b",
                    "POST",
                    {"activation_request_id": req_id},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                st, act_b = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/activate-b",
                    "POST",
                    {},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertTrue(act_b["activated"])
                self.assertEqual(act_b["emergency_state"]["paper_b_status"], "RELEASED")
                self.assertEqual(act_b["emergency_state"]["active_variant"], "B")

                # 7b. Replay of activate-b after one-time token consumed must be rejected
                st_replay, _ = _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/activate-b",
                    "POST",
                    {},
                    adm_tok,
                )
                self.assertEqual(st_replay, 403)

                # 10. Simultaneous Paper A and Paper B release blocked at CTR-042; student receives Paper B
                st_stu_a, _ = _http_json(
                    f"{base1}/api/v1/student/start",
                    "POST",
                    {"student_id": "STU-042-1", "centre_id": "CTR-042", "variant": "A"},
                    adm_tok,
                )
                self.assertEqual(st_stu_a, 403)
                st_stu, stu_res = _http_json(
                    f"{base1}/api/v1/student/start",
                    "POST",
                    {"student_id": "STU-042-1", "centre_id": "CTR-042", "variant": "B"},
                    adm_tok,
                )
                self.assertEqual(st_stu, 200)
                self.assertEqual(stu_res["variant"], "B")

                # Centre operational timeline for CTR-042 contains events and no keys
                st, c42_tl = _http_json(f"{base1}/api/v1/command/centres/CTR-042/timeline", "GET", None, adm_tok)
                self.assertEqual(st, 200)
                self.assertEqual(c42_tl["emergency_state"]["paper_a_status"], "FAILED")
                self.assertEqual(c42_tl["emergency_state"]["paper_b_status"], "RELEASED")
                self.assertGreaterEqual(len(c42_tl["events"]), 1)
                self.assertNotIn("PRIVATE KEY", json.dumps(c42_tl))
            finally:
                srv1.shutdown()
                srv1.server_close()

            # 9. Restart persistence of Command Center timeline and CTR-042 incident state
            rt2 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv2, rt2 = start_api_server("127.0.0.1", 0, runtime=rt2)
            th2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            th2.start()
            base2 = f"http://127.0.0.1:{srv2.server_port}"
            try:
                code_adm2 = TOTPVerifier.generate_code(rt2.totp_secrets["admin_1"])
                st, adm_login2 = _http_json(
                    f"{base2}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm2},
                )
                self.assertEqual(st, 200)
                adm_tok2 = adm_login2["access_token"]

                st, ov2 = _http_json(f"{base2}/api/v1/command/overview", "GET", None, adm_tok2)
                self.assertEqual(st, 200)
                self.assertEqual(ov2["operations"]["total_centres"], 500)
                self.assertGreaterEqual(ov2["operations"]["active_student_sessions"], 1)

                st, c42_tl2 = _http_json(f"{base2}/api/v1/command/centres/CTR-042/timeline", "GET", None, adm_tok2)
                self.assertEqual(st, 200)
                self.assertEqual(c42_tl2["emergency_state"]["paper_a_status"], "FAILED")
                self.assertEqual(c42_tl2["emergency_state"]["paper_b_status"], "RELEASED")
            finally:
                srv2.shutdown()
                srv2.server_close()


if __name__ == "__main__":
    unittest.main()
