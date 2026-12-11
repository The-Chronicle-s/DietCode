"""Live SSE streaming, Last-Event-ID recovery, RBAC, no-fake-data, and restart persistence tests."""

import http.client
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


def _read_sse_events(host: str, port: int, token: str, last_event_id: str = "", count: int = 1):
    """Connect to /api/v1/command/stream, read `count` named events, and return (status, events)."""
    conn = http.client.HTTPConnection(host, port, timeout=15)
    headers = {"Accept": "text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if last_event_id:
        headers["Last-Event-ID"] = last_event_id
    conn.request("GET", "/api/v1/command/stream?heartbeat_sec=1", headers=headers)
    resp = conn.getresponse()
    if resp.status != 200:
        conn.close()
        return resp.status, []

    events = []
    cur_id = ""
    cur_event = ""
    cur_data = []
    try:
        while len(events) < count:
            raw_line = resp.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8").rstrip("\r\n")
            if line.startswith(":"):
                continue
            if line == "":
                if cur_data:
                    events.append(
                        {
                            "id": cur_id,
                            "event": cur_event or "message",
                            "data": json.loads("\n".join(cur_data)),
                        }
                    )
                    cur_id = ""
                    cur_event = ""
                    cur_data = []
                continue
            if line.startswith("id:"):
                cur_id = line[3:].strip()
            elif line.startswith("event:"):
                cur_event = line[6:].strip()
            elif line.startswith("data:"):
                cur_data.append(line[5:].strip())
    finally:
        conn.close()
    return 200, events


class TestCommandCenterLiveSSE(unittest.TestCase):
    def test_live_sse_stream_no_fake_data_reconnect_and_restart(self) -> None:
        with tempfile.TemporaryDirectory() as work_dir:
            rt1 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv1, rt1 = start_api_server("127.0.0.1", 0, runtime=rt1)
            th1 = threading.Thread(target=srv1.serve_forever, daemon=True)
            th1.start()
            port1 = srv1.server_port
            base1 = f"http://127.0.0.1:{port1}"

            try:
                # Login admin & centre_1
                code_adm = TOTPVerifier.generate_code(rt1.totp_secrets["admin_1"])
                st, adm_log = _http_json(
                    f"{base1}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm},
                )
                self.assertEqual(st, 200)
                adm_tok = adm_log["access_token"]

                st, ctr_log = _http_json(
                    f"{base1}/api/v1/auth/login",
                    "POST",
                    {"username": "centre_1", "password": "CentrePass!11"},
                )
                self.assertEqual(st, 200)
                ctr_tok = ctr_log["access_token"]

                # 1. RBAC on SSE stream
                st_noauth, _ = _read_sse_events("127.0.0.1", port1, "", count=1)
                self.assertEqual(st_noauth, 401)
                st_ctr, _ = _read_sse_events("127.0.0.1", port1, ctr_tok, count=1)
                self.assertEqual(st_ctr, 403)

                # 2. Fresh DB confirms zero fake data
                st, ov0 = _http_json(f"{base1}/api/v1/command/overview", "GET", None, adm_tok)
                self.assertEqual(st, 200)
                ops0 = ov0["operations"]
                self.assertEqual(ops0["vault_status"], "NOT_UPLOADED")
                self.assertEqual(ops0["vault_questions"], 0)
                self.assertEqual(ops0["total_centres"], 0)
                self.assertEqual(ops0["online_centres"], 0)
                self.assertEqual(ops0["offline_centres"], 0)
                self.assertEqual(ops0["active_student_sessions"], 0)
                self.assertEqual(ops0["completed_student_sessions"], 0)
                self.assertEqual(ops0["paper_a_status"], "NOT_GENERATED")
                self.assertEqual(ops0["paper_b_status"], "NOT_GENERATED")

                # 3. Open live SSE subscriber and perform CSV upload -> receives vault_secured immediately
                received_live = []

                def _listen_once():
                    _, evs = _read_sse_events("127.0.0.1", port1, adm_tok, count=2)
                    received_live.extend(evs)

                sub_th = threading.Thread(target=_listen_once, daemon=True)
                sub_th.start()

                csv_text = generate_demo_biology_csv()
                st, up_res = _http_json(
                    f"{base1}/api/v1/workflow/vault/upload",
                    "POST",
                    {"csv_text": csv_text, "filename": "bio_3000.csv", "enforce_standard_3000": True},
                    adm_tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(up_res["total_questions"], 3000)

                sub_th.join(timeout=10)
                self.assertEqual(len(received_live), 2)
                self.assertEqual(received_live[0]["event"], "connected")
                self.assertEqual(received_live[1]["event"], "live_update")
                self.assertEqual(received_live[1]["data"]["event_type"], "vault_secured")
                seq_after_upload = received_live[1]["data"]["seq_id"]

                # 4. Run full workflow while SSE client is disconnected -> test Last-Event-ID replay!
                st, wf0 = _http_json(f"{base1}/api/v1/workflow/status", "GET", token=adm_tok)
                cer_sid = wf0["ceremony_status"]["session_id"]
                cer_nonce = wf0["ceremony_status"]["session_nonce"]
                trustee_tokens = {}
                for idx in (1, 2, 3):
                    uname = f"trustee_{idx}"
                    uid = f"u-tr-{idx}"
                    tcode = TOTPVerifier.generate_code(rt1.totp_secrets[uname])
                    st, tlog = _http_json(
                        f"{base1}/api/v1/auth/login",
                        "POST",
                        {"username": uname, "password": f"TrusteePass!{idx}0", "mfa_code": tcode},
                    )
                    ttok = tlog["access_token"]
                    trustee_tokens[idx] = ttok
                    sec_hex = f"{idx:032x}"
                    comm = TrusteeSeedCeremony.compute_commitment(cer_sid, cer_nonce, uid, sec_hex)
                    _http_json(f"{base1}/api/v1/workflow/ceremony/commit", "POST", {"commitment_hex": comm, "request_nonce": f"sse-c-{idx}"}, ttok)
                    _http_json(f"{base1}/api/v1/workflow/ceremony/reveal", "POST", {"secret_hex": sec_hex, "request_nonce": f"sse-r-{idx}"}, ttok)
                _http_json(f"{base1}/api/v1/workflow/ceremony/lock", "POST", {}, adm_tok)

                _http_json(f"{base1}/api/v1/workflow/generate", "POST", {"centre_count": 500, "variant": "A", "today_is_exam_day": True}, adm_tok)
                _http_json(f"{base1}/api/v1/workflow/generate", "POST", {"centre_count": 500, "variant": "B"}, adm_tok)
                for idx in (1, 2, 3):
                    ttok = trustee_tokens[idx]
                    _http_json(f"{base1}/api/v1/trustees/approve", "POST", {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "request_nonce": f"sse-a-{idx}"}, ttok)
                    _http_json(f"{base1}/api/v1/trustees/approve", "POST", {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "request_nonce": f"sse-b-{idx}"}, ttok)
                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
                _http_json(f"{base1}/api/v1/workflow/dispatch", "POST", {"idempotency_key": "sse-disp-1"}, adm_tok)
                _http_json(f"{base1}/api/v1/centre/verify", "POST", {"centre_id": "CTR-001"}, adm_tok)
                _http_json(f"{base1}/api/v1/centre/unlock-online", "POST", {"centre_id": "CTR-001", "variant": "A"}, adm_tok)
                st, stu_s = _http_json(f"{base1}/api/v1/student/start", "POST", {"student_id": "STU-SSE-1", "centre_id": "CTR-001", "variant": "A"}, adm_tok)
                self.assertEqual(st, 200)
                _http_json(f"{base1}/api/v1/student/end", "POST", {"exam_session_id": stu_s["exam_session_id"]}, adm_tok)
                st, inc = _http_json(f"{base1}/api/v1/command/centres/CTR-042/report-incident", "POST", {"reason": "Leak alert"}, adm_tok)
                _http_json(f"{base1}/api/v1/command/centres/CTR-042/authorise-b", "POST", {"activation_request_id": inc["replacement_request_id"]}, adm_tok)
                _http_json(f"{base1}/api/v1/command/centres/CTR-042/activate-b", "POST", {}, adm_tok)

                # Reconnect with Last-Event-ID = seq_after_upload -> must replay all 19 missed events in order, without vault_secured!
                st, replayed = _read_sse_events("127.0.0.1", port1, adm_tok, last_event_id=str(seq_after_upload), count=20)
                self.assertEqual(st, 200)
                self.assertEqual(replayed[0]["event"], "connected")
                ev_types = [e["data"]["event_type"] for e in replayed[1:]]
                self.assertNotIn("vault_secured", ev_types)
                for expected in (
                    "paper_generated",
                    "trustee_approved",
                    "quorum_verified",
                    "papers_dispatched",
                    "centre_verified",
                    "centre_unlocked",
                    "student_session_started",
                    "student_session_completed",
                    "centre_incident_reported",
                    "paper_b_authorised",
                    "paper_b_activated",
                ):
                    self.assertIn(expected, ev_types)

                # Verify no plaintext/keys leaked in any SSE payload
                dumped = json.dumps(replayed)
                self.assertNotIn("PRIVATE KEY", dumped)
                self.assertNotIn("What is", dumped)
                self.assertNotIn("AdminPass", dumped)
                last_seq = replayed[-1]["data"]["seq_id"]
            finally:
                srv1.shutdown()
                srv1.server_close()

            # 5. Restart backend & verify SQLite persists live events and overview matches
            rt2 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv2, rt2 = start_api_server("127.0.0.1", 0, runtime=rt2)
            th2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            th2.start()
            base2 = f"http://127.0.0.1:{srv2.server_port}"
            try:
                code_adm2 = TOTPVerifier.generate_code(rt2.totp_secrets["admin_1"])
                _, adm_log2 = _http_json(
                    f"{base2}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm2},
                )
                adm_tok2 = adm_log2["access_token"]
                st, ov2 = _http_json(f"{base2}/api/v1/command/overview", "GET", None, adm_tok2)
                self.assertEqual(st, 200)
                self.assertEqual(ov2["latest_seq_id"], last_seq)
                self.assertEqual(ov2["operations"]["vault_status"], "SECURED")
                self.assertEqual(ov2["operations"]["total_centres"], 500)
                self.assertEqual(ov2["operations"]["completed_student_sessions"], 1)
            finally:
                srv2.shutdown()
                srv2.server_close()


if __name__ == "__main__":
    unittest.main()
