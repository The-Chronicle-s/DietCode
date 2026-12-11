"""End-to-end tests for the Node.js crypto Security Suite & Red-Team Simulator."""

import json
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from api.server import GhostPaperAPIRuntime, start_api_server
from auth_access import TOTPVerifier


def _req(url: str, method: str = "GET", payload: dict | None = None, token: str | None = None, extra_headers: dict | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json", **(extra_headers or {})}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _anti_replay_headers(nonce: str, ts_ms: int | None = None) -> dict:
    return {
        "X-Nonce": nonce,
        "X-Timestamp": str(ts_ms if ts_ms is not None else int(time.time() * 1000)),
        "X-Device-Fingerprint": "test-fp-001",
    }


class TestSecuritySuite(unittest.TestCase):
    def test_full_security_suite_and_red_team_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rt = GhostPaperAPIRuntime(work_dir=tmpdir)
            srv, rt = start_api_server("127.0.0.1", 0, runtime=rt)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                code = TOTPVerifier.generate_code(rt.totp_secrets["admin_1"])
                st, login = _req(
                    f"{base}/api/v1/auth/login",
                    "POST",
                    {"username": "admin_1", "password": "AdminPass!99", "mfa_code": code},
                )
                self.assertEqual(st, 200)
                tok = login["access_token"]

                # 1. RAM-Only Paper Generation with 3-party entropy seed
                future_ms = int(time.time() * 1000) + 600_000
                st, gen = _req(
                    f"{base}/api/v1/security-suite/generate-ram",
                    "POST",
                    {
                        "hq_seed": "HQ-1",
                        "center_seed": "CTR-1",
                        "observer_seed": "OBS-1",
                        "release_epoch_ms": future_ms,
                        "hw_id": "HW-CTR-001",
                    },
                    tok,
                )
                self.assertEqual(st, 200)
                self.assertEqual(gen["telemetry"]["diskWritesBytes"], 0)
                self.assertGreater(gen["telemetry"]["ramAllocatedBytes"], 0)
                self.assertEqual(gen["telemetry"]["ramStatus"], "WIPED (0 KB)")

                # 2. Paper A Time-Lock enforcement (423 Locked)
                st_early, early = _req(
                    f"{base}/api/v1/security-suite/unlock-a",
                    "POST",
                    {},
                    tok,
                    _anti_replay_headers("nonce-early-1"),
                )
                self.assertEqual(st_early, 423)
                self.assertIn("423 Locked", early["error"])

                # 3. Anti-replay protection: duplicate nonce -> 403, expired timestamp -> 403
                st_dup, _ = _req(
                    f"{base}/api/v1/security-suite/unlock-a",
                    "POST",
                    {},
                    tok,
                    _anti_replay_headers("nonce-early-1"),
                )
                self.assertEqual(st_dup, 403)

                st_exp, _ = _req(
                    f"{base}/api/v1/security-suite/unlock-a",
                    "POST",
                    {},
                    tok,
                    _anti_replay_headers("nonce-exp-1", int(time.time() * 1000) - 30_000),
                )
                self.assertEqual(st_exp, 403)

                # 4. Paper B 3-of-3 offline unlock (single share fails, wrong HW-ID fails, all 3 succeed)
                shares = gen["diskStorageView"]["demoShares"]
                st_single, _ = _req(
                    f"{base}/api/v1/security-suite/unlock-b",
                    "POST",
                    {"piece1": shares["piece1Center"], "piece2": "", "piece3": "", "hw_id": "HW-CTR-001"},
                    tok,
                    _anti_replay_headers("nonce-b-1"),
                )
                self.assertEqual(st_single, 403)

                st_hw, hw_err = _req(
                    f"{base}/api/v1/security-suite/unlock-b",
                    "POST",
                    {"piece1": shares["piece1Center"], "piece2": shares["piece2Observer"], "piece3": shares["piece3HQ"], "hw_id": "HW-ROGUE"},
                    tok,
                    _anti_replay_headers("nonce-b-2"),
                )
                self.assertEqual(st_hw, 403)
                self.assertIn("HARDWARE_ID_MISMATCH", hw_err["error"])

                st_ok_b, ok_b = _req(
                    f"{base}/api/v1/security-suite/unlock-b",
                    "POST",
                    {"piece1": shares["piece1Center"], "piece2": shares["piece2Observer"], "piece3": shares["piece3HQ"], "hw_id": "HW-CTR-001"},
                    tok,
                    _anti_replay_headers("nonce-b-3"),
                )
                self.assertEqual(st_ok_b, 200)
                self.assertTrue(ok_b["verified"])

                # 5. Paper A normal unlock -> verifies SHA-256 & auto-wipes Paper B
                st_ok_a, ok_a = _req(
                    f"{base}/api/v1/security-suite/unlock-a",
                    "POST",
                    {"now_epoch_ms": future_ms + 1000},
                    tok,
                    _anti_replay_headers("nonce-a-ok"),
                )
                self.assertEqual(st_ok_a, 200)
                self.assertTrue(ok_a["verified"])

                _, st_after = _req(f"{base}/api/v1/security-suite/state", "GET", token=tok)
                self.assertTrue(st_after["diskStorageView"]["paperBWiped"])

                # 6. Zero-width Unicode watermark encode + decode
                wm = rt.crypto_bridge.call(
                    "watermark_encode",
                    {"text": "What is ATP?", "studentId": "STU-777", "seatId": "SEAT-19", "ip": "10.0.0.42"},
                )
                st_dec, dec = _req(
                    f"{base}/api/v1/security-suite/watermark/decode",
                    "POST",
                    {"text": wm["watermarkedText"]},
                    tok,
                )
                self.assertEqual(st_dec, 200)
                self.assertTrue(dec["found"])
                self.assertEqual(dec["student_id"], "STU-777")
                self.assertEqual(dec["seat_number"], "SEAT-19")
                self.assertEqual(dec["ip_address"], "10.0.0.42")

                # 7. Stage 1-4 Red-Team Attacks + Geo-Subnet + Blind RSA Grading + Kill-Switch
                for aid, expected_code in (
                    ("access_decoy", "DECOY_BANK_ACCESSED"),
                    ("honeyfile_trap", "HONEYFILE_TRIPWIRE_TRIGGERED"),
                    ("server_breach", "HARDWARE_ID_MISMATCH"),
                    ("single_key_unlock", "INSUFFICIENT_KEY_SHARES"),
                    ("bypass_timelock", "423 Locked: Pre-Exam Window"),
                    ("replay_clone", "403 SESSION_CLONE_REVOKED"),
                    ("spoof_subnet", "403 PERIMETER_VIOLATION"),
                    ("shadow_quarantine", "SHADOW_QUARANTINE_ACTIVE"),
                ):
                    st_rt, rt_res = _req(f"{base}/api/v1/security-suite/red-team", "POST", {"attack_id": aid}, tok)
                    self.assertEqual(st_rt, 200)
                    self.assertEqual(rt_res["code"], expected_code)

                # Geo-subnet enforcement on unlock_a
                st_geo, geo_err = _req(
                    f"{base}/api/v1/security-suite/unlock-a",
                    "POST",
                    {"subnet_ip": "185.220.101.4"},
                    tok,
                    _anti_replay_headers("nonce-geo-1"),
                )
                self.assertEqual(st_geo, 403)
                self.assertIn("PERIMETER_VIOLATION", geo_err["error"])

                # Stage 4: Dynamic per-student shuffle preview & ephemeral key destruction
                st_sh, sh = _req(f"{base}/api/v1/security-suite/shuffle-preview?student_a=STU-001&student_b=STU-002", "GET", token=tok)
                self.assertEqual(st_sh, 200)
                self.assertNotEqual(sh["studentA"]["hmacDigest"], sh["studentB"]["hmacDigest"])

                st_dk, dk = _req(f"{base}/api/v1/security-suite/destroy-question-key", "POST", {}, tok)
                self.assertEqual(st_dk, 200)
                self.assertEqual(dk["destroyedCount"], 1)

                # Stage 4: Blind RSA-OAEP submission + offline grading + DB tamper detection
                st_sub, sub = _req(
                    f"{base}/api/v1/security-suite/blind-submit",
                    "POST",
                    {"student_id": "STU-001", "question_id": "Q-1", "selected_option": "A", "correct_option": "A"},
                    tok,
                )
                self.assertEqual(st_sub, 200)
                self.assertTrue(sub["ciphertextPreview"].startswith("ENC_SUBMISSION_"))

                st_gr, gr = _req(f"{base}/api/v1/security-suite/grade-offline", "POST", {}, tok)
                self.assertEqual(st_gr, 200)
                self.assertEqual(gr["score"], 1)
                self.assertFalse(gr["tamperDetected"])

                st_tam, tam_res = _req(f"{base}/api/v1/security-suite/red-team", "POST", {"attack_id": "db_tampering"}, tok)
                self.assertEqual(st_tam, 200)
                self.assertIn("HASH_CHAIN_BROKEN", tam_res["code"])

                st_ks, ks = _req(
                    f"{base}/api/v1/security-suite/kill-switch",
                    "POST",
                    {"active": True},
                    tok,
                    _anti_replay_headers("nonce-ks-1"),
                )
                self.assertEqual(st_ks, 200)
                self.assertTrue(ks["lockdownActive"])

                # 8. Ed25519 signature, ECDH-HKDF, Merkle inclusion proof, and 15-Point Judge Audit
                st_ed_ok, ed_ok = _req(f"{base}/api/v1/security-suite/verify-ed25519", "POST", {"tamper": False}, tok)
                self.assertEqual(st_ed_ok, 200)
                self.assertTrue(ed_ok["valid"])
                st_ed_bad, ed_bad = _req(f"{base}/api/v1/security-suite/verify-ed25519", "POST", {"tamper": True}, tok)
                self.assertEqual(st_ed_bad, 200)
                self.assertFalse(ed_bad["valid"])

                st_ecdh, ecdh = _req(f"{base}/api/v1/security-suite/ecdh-handshake", "POST", {}, tok)
                self.assertEqual(st_ecdh, 200)
                self.assertTrue(ecdh["verified"])
                self.assertTrue(ecdh["ephemeralPrivKeysWiped"])

                st_mp, mp = _req(f"{base}/api/v1/security-suite/merkle-proof", "POST", {"leaf_index": 16}, tok)
                self.assertEqual(st_mp, 200)
                self.assertTrue(mp["verified"])

                _req(f"{base}/api/v1/security-suite/red-team", "POST", {"attack_id": "restore_chain"}, tok)
                st_ja, ja = _req(f"{base}/api/v1/security-suite/judge-audit", "POST", {}, tok)
                self.assertEqual(st_ja, 200)
                self.assertEqual(ja["passedCount"], 15)
                self.assertEqual(ja["summary"], "15/15 DEFENSES VERIFIED")
            finally:
                srv.shutdown()
                srv.server_close()
                rt.close()


if __name__ == "__main__":
    unittest.main()
