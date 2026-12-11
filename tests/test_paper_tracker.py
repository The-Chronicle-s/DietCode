"""PAPER TRACKER (Real-Time Paper Security Monitoring) 12-scenario end-to-end tests."""

import base64
import http.client
import json
import os
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from api.server import GhostPaperAPIRuntime, start_api_server
from auth_access import TOTPVerifier
from secure_workflow import TrusteeSeedCeremony, generate_demo_biology_csv
from secure_workflow.paper_tracker import CentrePaperTrackerAgent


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
    conn = http.client.HTTPConnection(host, port, timeout=15)
    headers = {"Accept": "text/event-stream", "Authorization": f"Bearer {token}"}
    if last_event_id:
        headers["Last-Event-ID"] = last_event_id
    conn.request("GET", "/api/v1/command/stream?heartbeat_sec=1", headers=headers)
    resp = conn.getresponse()
    if resp.status != 200:
        conn.close()
        return resp.status, []
    events = []
    cur_id = ""
    cur_ev = ""
    cur_data = []
    try:
        while len(events) < count:
            line_raw = resp.readline()
            if not line_raw:
                break
            line = line_raw.decode("utf-8").rstrip("\r\n")
            if line.startswith(":"):
                continue
            if line == "":
                if cur_data:
                    events.append({"id": cur_id, "event": cur_ev or "message", "data": json.loads("\n".join(cur_data))})
                    cur_id = ""
                    cur_ev = ""
                    cur_data = []
                continue
            if line.startswith("id:"):
                cur_id = line[3:].strip()
            elif line.startswith("event:"):
                cur_ev = line[6:].strip()
            elif line.startswith("data:"):
                cur_data.append(line[5:].strip())
    finally:
        conn.close()
    return 200, events


class TestPaperTracker(unittest.TestCase):
    def _setup_exam(self, base: str, rt: GhostPaperAPIRuntime):
        code_adm = TOTPVerifier.generate_code(rt.totp_secrets["admin_1"])
        _, adm_log = _http_json(
            f"{base}/api/v1/auth/login",
            "POST",
            {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code_adm},
        )
        adm_tok = adm_log["access_token"]
        _, ctr_log = _http_json(
            f"{base}/api/v1/auth/login",
            "POST",
            {"username": "centre_1", "password": "CentrePass!11"},
        )
        ctr_tok = ctr_log["access_token"]

        _http_json(
            f"{base}/api/v1/workflow/vault/upload",
            "POST",
            {"csv_text": generate_demo_biology_csv(), "filename": "bio_3000.csv", "enforce_standard_3000": True},
            adm_tok,
        )
        _, wf0 = _http_json(f"{base}/api/v1/workflow/status", "GET", token=adm_tok)
        cer_sid = wf0["ceremony_status"]["session_id"]
        cer_nonce = wf0["ceremony_status"]["session_nonce"]
        t_toks = {}
        for idx in (1, 2, 3):
            uname = f"trustee_{idx}"
            tcode = TOTPVerifier.generate_code(rt.totp_secrets[uname])
            _, tlog = _http_json(
                f"{base}/api/v1/auth/login",
                "POST",
                {"username": uname, "password": f"TrusteePass!{idx}0", "mfa_code": tcode},
            )
            ttok = tlog["access_token"]
            t_toks[idx] = ttok
            sec_hex = f"{idx:032x}"
            comm = TrusteeSeedCeremony.compute_commitment(cer_sid, cer_nonce, f"u-tr-{idx}", sec_hex)
            _http_json(f"{base}/api/v1/workflow/ceremony/commit", "POST", {"commitment_hex": comm, "request_nonce": f"pt-c-{idx}"}, ttok)
            _http_json(f"{base}/api/v1/workflow/ceremony/reveal", "POST", {"secret_hex": sec_hex, "request_nonce": f"pt-r-{idx}"}, ttok)
        _http_json(f"{base}/api/v1/workflow/ceremony/lock", "POST", {}, adm_tok)
        _http_json(f"{base}/api/v1/workflow/generate", "POST", {"centre_count": 500, "variant": "A", "today_is_exam_day": True}, adm_tok)
        _http_json(f"{base}/api/v1/workflow/generate", "POST", {"centre_count": 500, "variant": "B"}, adm_tok)
        for idx in (1, 2, 3):
            _http_json(f"{base}/api/v1/trustees/approve", "POST", {"paper_id": "DISPATCH_BATCH_A", "variant": "A", "request_nonce": f"pt-a-{idx}"}, t_toks[idx])
            _http_json(f"{base}/api/v1/trustees/approve", "POST", {"paper_id": "DISPATCH_BATCH_B", "variant": "B", "request_nonce": f"pt-b-{idx}"}, t_toks[idx])
        _http_json(f"{base}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)
        _http_json(f"{base}/api/v1/workflow/dispatch", "POST", {"idempotency_key": "pt-disp-1"}, adm_tok)
        return adm_tok, ctr_tok

    def test_paper_tracker_all_12_scenarios_and_restart(self) -> None:
        with tempfile.TemporaryDirectory() as work_dir:
            rt1 = GhostPaperAPIRuntime(work_dir=work_dir)
            srv1, rt1 = start_api_server("127.0.0.1", 0, runtime=rt1)
            th1 = threading.Thread(target=srv1.serve_forever, daemon=True)
            th1.start()
            port1 = srv1.server_port
            base1 = f"http://127.0.0.1:{port1}"

            try:
                adm_tok, ctr_tok = self._setup_exam(base1, rt1)

                # Register CentrePaperTrackerAgent for CTR-001 and CTR-042
                agent_1 = CentrePaperTrackerAgent("CTR-001", "DEV-CTR-001", os.path.join(work_dir, "agent1_q.db"))
                agent_42 = CentrePaperTrackerAgent("CTR-042", "DEV-CTR-042", os.path.join(work_dir, "agent42_q.db"))
                st, _ = _http_json(
                    f"{base1}/api/v1/paper-tracker/agents/register",
                    "POST",
                    {
                        "centre_id": "CTR-001",
                        "device_id": "DEV-CTR-001",
                        "public_key_b64": base64.b64encode(agent_1.public_key_pem.encode("ascii")).decode("ascii"),
                    },
                    ctr_tok,
                )
                self.assertEqual(st, 200)
                st, _ = _http_json(
                    f"{base1}/api/v1/paper-tracker/agents/register",
                    "POST",
                    {
                        "centre_id": "CTR-042",
                        "device_id": "DEV-CTR-042",
                        "public_key_b64": base64.b64encode(agent_42.public_key_pem.encode("ascii")).decode("ascii"),
                    },
                    adm_tok,
                )
                self.assertEqual(st, 200)

                # 11. Valid authorised access first -> INFO only, 0 critical alerts
                st_ok, res_ok = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "variant": "A", "device_id": "DEV-CTR-001"},
                    ctr_tok,
                )
                self.assertEqual(st_ok, 200)
                self.assertTrue(res_ok["unlocked"])
                _, ov_clean = _http_json(f"{base1}/api/v1/paper-tracker/overview", "GET", None, adm_tok)
                self.assertEqual(ov_clean["critical_alerts"], 0)
                self.assertEqual(ov_clean["alerts"][0]["event_type"], "AUTHORISED_ACCESS")
                self.assertEqual(ov_clean["alerts"][0]["severity"], "INFO")

                # 2. Unauthorised Paper B access (not released) -> blocked 403
                st_b, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "variant": "B", "device_id": "DEV-CTR-001"},
                    ctr_tok,
                )
                self.assertEqual(st_b, 403)

                # 3. Decryption before time T -> blocked 400 + EARLY_DECRYPTION_ATTEMPT
                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": 3600}, adm_tok)
                st_early, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "variant": "A", "device_id": "DEV-CTR-001"},
                    ctr_tok,
                )
                self.assertEqual(st_early, 400)
                _http_json(f"{base1}/api/v1/workflow/release-time", "POST", {"offset_seconds": -5}, adm_tok)

                # 4. Access from unregistered device -> blocked 403 + UNREGISTERED_DEVICE_ACCESS
                st_unreg, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-001", "variant": "A", "device_id": "DEV-ROGUE-999"},
                    ctr_tok,
                )
                self.assertEqual(st_unreg, 403)

                # 6. Access another centre's paper (CTR-001 tries CTR-002) -> blocked 403 + CROSS_CENTRE_ACCESS_ATTEMPT
                st_idor, _ = _http_json(
                    f"{base1}/api/v1/centre/status?centre_id=CTR-002",
                    "GET",
                    None,
                    ctr_tok,
                )
                self.assertEqual(st_idor, 403)

                # 1. Unauthorised Paper A access (after incident fails Paper A at CTR-042) -> blocked 403
                _http_json(
                    f"{base1}/api/v1/command/centres/CTR-042/report-incident",
                    "POST",
                    {"reason": "Paper A compromised"},
                    adm_tok,
                )
                st_a_fail, _ = _http_json(
                    f"{base1}/api/v1/centre/unlock-online",
                    "POST",
                    {"centre_id": "CTR-042", "variant": "A"},
                    adm_tok,
                )
                self.assertEqual(st_a_fail, 403)

                # 7. Repeated failed authentication -> locked out + REPEATED_AUTH_FAILURE
                for _ in range(6):
                    _http_json(
                        f"{base1}/api/v1/auth/login",
                        "POST",
                        {"username": "setter_1", "password": "WrongPassword!"},
                    )

                # 5. Modify protected encrypted paper package -> CentrePaperTrackerAgent detects SHA-256 tamper & notifies backend
                pkg_file = os.path.join(work_dir, "ctr042_paper_a.enc")
                with open(pkg_file, "wb") as f:
                    f.write(b"ENCRYPTED-PACKAGE-V1")
                agent_42.watch_protected_file(pkg_file)
                with open(pkg_file, "wb") as f:
                    f.write(b"TAMPERED-PACKAGE-BYTES")

                def _send_to_backend(ev):
                    st_ev, _ = _http_json(f"{base1}/api/v1/paper-tracker/events", "POST", ev, adm_tok)
                    self.assertEqual(st_ev, 200)

                tamper_evs = agent_42.scan_protected_storage(send_fn=_send_to_backend, exam_id="EXAM-1")
                self.assertEqual(len(tamper_evs), 1)
                self.assertEqual(tamper_evs[0]["event_type"], "PACKAGE_TAMPER_DETECTED")

                # 10. Duplicate and forged events rejected
                st_dup, _ = _http_json(f"{base1}/api/v1/paper-tracker/events", "POST", tamper_evs[0], adm_tok)
                self.assertEqual(st_dup, 409)

                forged_ev = dict(tamper_evs[0])
                forged_ev["alert_id"] = "PT-FORGED-1"
                forged_ev["event_type"] = "UNAUTHORISED_PAPER_ACCESS"
                st_forg, _ = _http_json(f"{base1}/api/v1/paper-tracker/events", "POST", forged_ev, adm_tok)
                self.assertEqual(st_forg, 403)

                # 8 & 9. Disconnect centre from network, queue monitored event, reconnect & verify SSE delivery to Command Center
                agent_1.network_available = False
                offline_ev, sent_now = agent_1.emit_event(
                    send_fn=None,
                    event_type="FILE_EXPORT_OR_COPY_BLOCKED",
                    category="FILE_HANDLING",
                    severity="HIGH",
                    action_taken="BLOCKED",
                    evidence={"file": "ctr001_paper_a.enc"},
                )
                self.assertFalse(sent_now)
                self.assertEqual(agent_1.pending_queue_count(), 1)

                _, ov_pre = _http_json(f"{base1}/api/v1/command/overview", "GET", None, adm_tok)
                seq_before = ov_pre["latest_seq_id"]

                sse_received = []
                def _listen():
                    _, evs = _read_sse_events("127.0.0.1", port1, adm_tok, last_event_id=str(seq_before), count=2)
                    sse_received.extend(evs)
                sth = threading.Thread(target=_listen, daemon=True)
                sth.start()

                agent_1.network_available = True
                flushed = agent_1.flush_queue(lambda ev: _http_json(f"{base1}/api/v1/paper-tracker/events", "POST", ev, ctr_tok))
                self.assertEqual(flushed, 1)
                self.assertEqual(agent_1.pending_queue_count(), 0)
                sth.join(timeout=10)
                self.assertEqual(len(sse_received), 2)
                self.assertEqual(sse_received[1]["data"]["event_type"], "paper_tracker_alert")
                self.assertEqual(sse_received[1]["data"]["payload"]["alert_id"], offline_ev["alert_id"])

                # Verify all expected event types were recorded & no plaintext/keys leaked
                _, ov_final = _http_json(f"{base1}/api/v1/paper-tracker/overview", "GET", None, adm_tok)
                recorded_types = {a["event_type"] for a in ov_final["alerts"]}
                for req_type in (
                    "AUTHORISED_ACCESS",
                    "UNAUTHORISED_PAPER_ACCESS",
                    "EARLY_DECRYPTION_ATTEMPT",
                    "UNREGISTERED_DEVICE_ACCESS",
                    "CROSS_CENTRE_ACCESS_ATTEMPT",
                    "REPEATED_AUTH_FAILURE",
                    "PACKAGE_TAMPER_DETECTED",
                    "FILE_EXPORT_OR_COPY_BLOCKED",
                ):
                    self.assertIn(req_type, recorded_types)
                dumped = json.dumps(ov_final)
                self.assertNotIn("PRIVATE KEY", dumped)
                self.assertNotIn("What is", dumped)
                total_alerts_before_restart = ov_final["total_events_recorded"]
                agent_1.close()
                agent_42.close()
            finally:
                srv1.shutdown()
                srv1.server_close()

            # 12. Restart backend and verify persisted alerts survive in SQLite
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
                st2, ov2 = _http_json(f"{base2}/api/v1/paper-tracker/overview", "GET", None, adm_tok2)
                self.assertEqual(st2, 200)
                self.assertEqual(ov2["total_events_recorded"], total_alerts_before_restart)
                self.assertGreaterEqual(ov2["critical_alerts"], 3)
            finally:
                srv2.shutdown()
                srv2.server_close()


if __name__ == "__main__":
    unittest.main()
