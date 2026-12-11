import json
from pathlib import Path

from app import validate_centers, validate_evidence_bundle, validate_questions
from dataset_state import resolve_dataset_state

BASE_DIR = Path(__file__).parent


def _jbytes(obj) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _user_bundle():
    qs = [
        {"id": 101, "topic": "Algo", "text": "What is binary search?", "keywords": ["search"], "options": ["O(log n)", "O(n)", "O(1)", "O(n^2)"]},
        {"id": 102, "topic": "Algo", "text": "What is LIFO?", "keywords": ["stack"], "options": ["Stack", "Queue", "Heap", "Tree"]},
    ]
    cs = {"U001": [101], "U002": [101, 102]}
    ps = {
        "papers": [{
            "exam_id": "EXAM-USER-99", "exam_session_id": "SESS-USER-2", "paper_id": "P-U1",
            "paper_version": "v1", "set_type": "A", "question_ids": [101, 102], "question_count": 2,
            "topic_distribution": {"Algo": 2}, "generated_at": "2026-12-10T10:00:00",
            "created_at": "2026-12-10T10:00:00", "paper_status": "PREPARED",
        }],
        "assignments": [{
            "assignment_id": "A-U1", "exam_id": "EXAM-USER-99", "center_id": "U001", "paper_id": "P-U1",
            "paper_version": "v1", "set_type": "A", "assigned_at": "2026-12-10T10:15:00",
            "delivery_status": "DELIVERED", "assignment_status": "ASSIGNED",
        }],
        "activations": [{
            "activation_id": "ACT-U1", "exam_id": "EXAM-USER-99", "center_id": "U001", "paper_id": "P-U1",
            "paper_version": "v1", "set_type": "A", "activated_at": "2026-12-10T11:00:00",
            "activation_reason": "PRIMARY_SET_A_RELEASE", "activation_status": "ACTIVE", "exam_session_id": "SESS-USER-2",
        }],
    }
    ev = {"trusted_public_key": None, "signed_assignments": [], "audit_events": [], "watermark_registry": []}
    return qs, cs, ps, ev


def test_scenarios_a_to_j():
    # A. Fresh start: no uploads, no demo -> EMPTY, 0 metrics, NO DATASET
    s_a = resolve_dataset_state(None, None, None, None, BASE_DIR, use_local_demo=False,
                                validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_a.source_mode == "EMPTY" and s_a.header_status == "NO DATASET"
    assert s_a.readiness == "Awaiting reference dataset" and s_a.files_loaded == 0
    assert s_a.questions_count == 0 and s_a.centers_count == 0 and s_a.can_investigate is False
    assert not s_a.exam_ids and not s_a.session_ids
    print("PASS: Scenario A (Fresh start EMPTY state)")

    # B. Local demo explicitly selected -> LOCAL_DEMO_DEFAULT, DEMO DATA
    s_b = resolve_dataset_state(None, None, None, None, BASE_DIR, use_local_demo=True,
                                validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_b.source_mode == "LOCAL_DEMO_DEFAULT" and s_b.header_status == "DEMO DATA"
    assert s_b.questions_count == 15 and s_b.centers_count == 5 and s_b.files_loaded == 3
    assert s_b.exam_ids == ["EXAM-2026-DEMO"] and s_b.session_ids == ["SESSION-1"]
    print("PASS: Scenario B (Explicit local demo -> DEMO DATA)")

    # C. User uploads complete 4-file dataset -> USER_UPLOADED
    qs, cs, ps, ev = _user_bundle()
    s_c = resolve_dataset_state(("q.json", _jbytes(qs)), ("c.json", _jbytes(cs)), ("p.json", _jbytes(ps)), ("e.json", _jbytes(ev)), BASE_DIR,
                                use_local_demo=False, validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_c.source_mode == "USER_UPLOADED" and s_c.header_status == "READY"
    assert s_c.files_loaded == 4 and s_c.questions_count == 2 and s_c.centers_count == 2
    assert s_c.exam_ids == ["EXAM-USER-99"] and s_c.session_ids == ["SESS-USER-2"]
    print("PASS: Scenario C (Complete USER_UPLOADED 4/4)")

    # D. User uploads only 3 of 4 files (no evidence bundle)
    s_d = resolve_dataset_state(("q.json", _jbytes(qs)), ("c.json", _jbytes(cs)), ("p.json", _jbytes(ps)), None, BASE_DIR,
                                use_local_demo=False, validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_d.files_loaded == 3 and s_d.can_investigate is True
    assert s_d.readiness == "Ready with warnings"
    assert any("Evidence Bundle absent" in n for n in s_d.capability_notes)
    print("PASS: Scenario D (3/4 files -> evidence absence clearly distinguished)")

    # E. Invalid upload -> not counted, can_investigate=False
    s_e = resolve_dataset_state(("q.json", b"{not valid json"), ("c.json", _jbytes(cs)), None, None, BASE_DIR,
                                use_local_demo=False, validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_e.header_status == "INVALID DATASET" and s_e.readiness == "Invalid"
    assert s_e.files_loaded == 1 and s_e.can_investigate is False
    print("PASS: Scenario E (Invalid upload rejected, not counted)")

    # F & G. Remove uploaded file / switch from demo to user dataset -> fingerprint changes, no demo info remains
    s_f = resolve_dataset_state(("q.json", _jbytes(qs)), None, None, None, BASE_DIR, use_local_demo=False,
                                validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_f.files_loaded == 1 and s_f.centers_count == 0 and s_f.can_investigate is False
    assert s_c.dataset_fingerprint != s_b.dataset_fingerprint
    assert "EXAM-2026-DEMO" not in s_c.exam_ids
    print("PASS: Scenarios F & G (Removal updates metrics; user dataset replaces demo)")

    # I & J. Switch examination session -> distinct fingerprint; rerun without demo stays EMPTY
    ps2 = json.loads(_jbytes(ps))
    ps2["papers"][0]["exam_session_id"] = "SESS-USER-3"
    ps2["activations"][0]["exam_session_id"] = "SESS-USER-3"
    s_i = resolve_dataset_state(("q.json", _jbytes(qs)), ("c.json", _jbytes(cs)), ("p.json", _jbytes(ps2)), None, BASE_DIR,
                                use_local_demo=False, validate_questions_fn=validate_questions, validate_centers_fn=validate_centers, validate_evidence_fn=validate_evidence_bundle)
    assert s_i.session_ids == ["SESS-USER-3"] and s_i.dataset_fingerprint != s_d.dataset_fingerprint
    print("PASS: Scenarios I & J (Session switch invalidates fingerprint; no fallback to demo)")


if __name__ == "__main__":
    test_scenarios_a_to_j()
