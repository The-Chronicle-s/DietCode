import base64
import io
import json
from pathlib import Path
import time
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from app import validate_centers, validate_evidence_bundle, validate_questions
from document_ingestion import ingest_document
from evidence_verification import canonicalize_payload, correlate_evidence
from matcher import DEFAULT_MATCHING_CONFIG, QuestionBankIndex, assess_question_matching_confidence, match_document
from paper_integration import analyze_set_evidence, validate_and_load_bundle
from pdf_report import generate_forensic_pdf_report
from scorer import assess_centers
from test_pipeline import build_synthetic_questions
from universal_input import (
    adapt_centers_data,
    adapt_evidence_bundle,
    adapt_paper_integration_data,
    adapt_questions_data,
    check_zip_safety,
    inspect_uploaded_file,
    parse_csv_records,
    parse_xlsx_records,
)
from verdict import determine_verdict


def _make_minimal_xlsx(rows: list[list[str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
        row_xml = []
        for r_idx, row in enumerate(rows, start=1):
            cells = []
            for c_idx, val in enumerate(row):
                col = chr(ord("A") + c_idx)
                esc = str(val).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                cells.append(f'<c r="{col}{r_idx}" t="inlineStr"><is><t>{esc}</t></is></c>')
            row_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
        sheet = f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{"".join(row_xml)}</sheetData></worksheet>'
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def test_questions_variations():
    # 1. Object keyed by ID + aliases + A-D / a-d / 1-4 options + extra fields
    raw_obj = {
        "1": {
            "question_text": "What is 2 + 2?",
            "tags": "math, arithmetic",
            "choices": {"a": "3", "b": "4", "c": "5", "d": "6"},
            "setter": "S-01",
        },
        "2": {
            "questionId": 2,
            "question": "What is the boiling point of water?",
            "keywords": ["water", "boiling"],
            "answer_options": {"1": "50C", "2": "100C", "3": "150C", "4": "200C"},
        },
    }
    res = adapt_questions_data(raw_obj)
    assert res.status in ("Ready", "Ready with warnings"), res
    assert res.record_count == 2
    assert res.normalized_data[0]["options"] == ["3", "4", "5", "6"]
    assert res.normalized_data[1]["options"] == ["50C", "100C", "150C", "200C"]
    assert validate_questions(res.normalized_data) is None

    # 2. Medium confidence confirmation flow
    med = adapt_questions_data([{"id": 1, "body": "Question body?", "answers": ["A", "B"]}], confirm_medium=False)
    assert med.status == "Needs confirmation"
    med_ok = adapt_questions_data([{"id": 1, "body": "Question body?", "answers": ["A", "B"]}], confirm_medium=True)
    assert med_ok.status in ("Ready", "Ready with warnings") and med_ok.normalized_data[0]["text"] == "Question body?"

    # 3. Duplicate IDs and empty rejected
    dup = adapt_questions_data([
        {"id": 1, "text": "Q1", "keywords": [], "options": ["a", "b"]},
        {"id": 1, "text": "Q2", "keywords": [], "options": ["a", "b"]},
    ])
    assert dup.status == "Invalid"
    assert adapt_questions_data([]).status == "Invalid"

    # 4. CSV & XLSX question import
    csv_bytes = b"question_id,question_text,keywords,options,topic\n10,Explain gravity.,physics|mass,A|B|C|D,Physics\n"
    csv_rows = parse_csv_records(csv_bytes)
    csv_res = adapt_questions_data(csv_rows, "q.csv")
    assert csv_res.status in ("Ready", "Ready with warnings") and csv_res.normalized_data[0]["id"] == 10

    xlsx_bytes = _make_minimal_xlsx([
        ["question_id", "question_text", "keywords", "options"],
        ["11", "Explain inertia.", "physics", "Opt1|Opt2|Opt3|Opt4"],
    ])
    xlsx_rows = parse_xlsx_records(xlsx_bytes)
    xlsx_res = adapt_questions_data(xlsx_rows, "q.xlsx")
    assert xlsx_res.status in ("Ready", "Ready with warnings") and xlsx_res.normalized_data[0]["id"] == 11
    print("PASS: Test A (Questions schema, CSV, XLSX, medium confirmation, rejection)")


def test_centers_variations():
    raw_list = [
        {"centre_id": "001", "assigned_question_ids": ["1", "007"]},
        {"centerId": "C002", "questions": [2, 3]},
    ]
    res = adapt_centers_data(raw_list, known_question_ids={1, "007", 2})
    assert res.status == "Ready with warnings"  # QID 3 missing warning
    assert "001" in res.normalized_data and res.normalized_data["001"] == [1, "007"]
    assert validate_centers(res.normalized_data) is None

    # Duplicate centre ID rejected
    dup = adapt_centers_data([
        {"centre_id": "C001", "question_ids": [1]},
        {"center_id": "C001", "question_ids": [2]},
    ])
    assert dup.status == "Invalid"
    print("PASS: Test B (Centres aliases, leading-zero preservation, duplicate & ref checks)")


def test_paper_integration_variations():
    raw = {
        "papers": [
            {
                "examId": "EX-1",
                "session_id": "S-1",
                "paperId": "P-A",
                "version": "v1",
                "set": "Set A",
                "questions": [1, 2],
                "topic_distribution": {"Math": 2},
                "generated_at": "2026-12-10 08:00:00",
                "created_at": "2026-12-10 08:00:00",
                "paper_status": "PREPARED",
            }
        ],
        "assignments": [
            {
                "assignmentId": "A-1",
                "examId": "EX-1",
                "centre_id": "C001",
                "paperId": "P-A",
                "version": "v1",
                "set": "SET_A",
                "assigned_at": "2026-12-10 08:30:00",
                "delivery_status": "DELIVERED",
                "assignment_status": "ASSIGNED",
            }
        ],
        "activations": [
            {
                "activationId": "ACT-1",
                "examId": "EX-1",
                "centre_id": "C001",
                "paperId": "P-A",
                "version": "v1",
                "set": "A",
                "activated_at": "2026-12-10 09:00:00",
                "activation_reason": "PRIMARY_SET_A_RELEASE",
                "activation_status": "ACTIVE",
            }
        ],
    }
    res = adapt_paper_integration_data(raw)
    assert res.status in ("Ready", "Ready with warnings")
    bundle = validate_and_load_bundle(res.normalized_data, known_question_ids={1, 2}, known_center_ids={"C001"})
    assert bundle.papers[0].set_type == "A"
    assert bundle.papers[0].question_count == 2
    print("PASS: Test C (Paper integration aliases, Set A/B variants, timestamp normalization)")


def test_evidence_cryptographic_preservation():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    payload = {
        "assignment_id": "A-1",
        "exam_id": "EX-1",
        "exam_session_id": "S-1",
        "center_id": "C001",
        "paper_id": "P-A",
        "paper_version": "v1",
        "set_type": "A",
        "assigned_at": "2026-12-10T08:30:00",
    }
    sig = base64.b64encode(priv.sign(canonicalize_payload(payload))).decode("ascii")

    # Alias keys on outer envelope ONLY; signed payload stays untouched
    raw_ev = {
        "public_key": pub_pem,
        "assignments": [{"payload": payload, "signature": sig}],
        "watermarks": [{"watermark_id": "WM-C001-2026", "exam_id": "EX-1", "paper_id": "P-A", "paper_version": "v1", "center_id": "C001", "set_type": "A", "assignment_id": "A-1"}],
        "signed_audit_events": [],
    }
    res = adapt_evidence_bundle(raw_ev)
    assert res.status == "Ready"
    assert validate_evidence_bundle(res.normalized_data) is None
    corr = correlate_evidence(
        center_assessment={"center_results": []},
        extracted_text="WM-C001-2026",
        evidence_bundle=res.normalized_data,
    )
    assert corr["signed_assignment_results"][0]["status"] == "VERIFIED"
    assert corr["watermark_result"]["status"] == "VERIFIED"

    # Tampered payload must still fail signature verification
    tampered = dict(payload, center_id="C999")
    res_bad = adapt_evidence_bundle({"public_key": pub_pem, "assignments": [{"payload": tampered, "signature": sig}]})
    corr_bad = correlate_evidence({"center_results": []}, evidence_bundle=res_bad.normalized_data)
    assert corr_bad["signed_assignment_results"][0]["status"] == "INVALID_SIGNATURE"
    print("PASS: Test D (Evidence bundle aliases preserve Ed25519 signature integrity)")


def test_file_detection_and_fuzz():
    # Magic byte mismatch (.txt holding PDF header)
    insp = inspect_uploaded_file("../../evil/fake.txt", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj")
    assert insp.filename == "fake.txt"
    assert insp.detected_type == "PDF"
    assert insp.extension_mismatch is True

    # Document ingestion preserves mismatch warning
    doc = ingest_document("../../evil/fake.txt", b"%PDF-1.4\nhello")
    assert any("disagrees" in w for w in doc.warnings)

    # Fuzz / malformed inputs must never raise unhandled exceptions
    fuzz_inputs = [None, 123, "", {}, [], [None, "str", 42], {"a": None}, [{"id": True, "text": "\u2603 \u221e \U0001f9ea"}]]
    for item in fuzz_inputs:
        r1 = adapt_questions_data(item)
        r2 = adapt_centers_data(item)
        r3 = adapt_paper_integration_data(item)
        r4 = adapt_evidence_bundle(item)
        assert r1.status in ("Ready", "Ready with warnings", "Needs confirmation", "Invalid")
        assert r2.status in ("Ready", "Ready with warnings", "Needs confirmation", "Invalid")
        assert r3.status in ("Ready", "Ready with warnings", "Needs confirmation", "Invalid")
        assert r4.status in ("Ready", "Ready with warnings", "Needs confirmation", "Invalid")

    # Truncated/corrupted binary
    bad_insp = inspect_uploaded_file("broken.png", b"\x00\x01\x02\x03")
    assert bad_insp.is_corrupted is True
    print("PASS: Test E & F (Magic-byte mismatch, path sanitization, fuzz inputs never crash)")


def test_full_scale_adapted_e2e():
    t0 = time.perf_counter()
    raw_qs = [
        {
            "question_id": q["id"],
            "question_text": q["text"],
            "tags": q["keywords"],
            "choices": {"A": q["options"][0], "B": q["options"][1], "C": q["options"][2], "D": q["options"][3]},
            "topic_name": q["topic"],
        }
        for q in build_synthetic_questions(3000)
    ]
    raw_cs = [
        {"centre_id": f"C{i:03d}", "assigned_question_ids": list(range(1, 90)) + [200 + i]}
        for i in range(1, 501)
    ]
    q_res = adapt_questions_data(raw_qs)
    c_res = adapt_centers_data(raw_cs, known_question_ids={q["id"] for q in q_res.normalized_data})
    assert q_res.record_count == 3000 and c_res.record_count == 500

    idx = QuestionBankIndex(q_res.normalized_data, config=DEFAULT_MATCHING_CONFIG)
    dm = match_document(q_res.normalized_data[0]["text"], q_res.normalized_data, index=idx)
    mc = assess_question_matching_confidence(dm["chunk_results"])
    ca = assess_centers(dm["matched_question_ids"], c_res.normalized_data)
    vr = determine_verdict(ca)
    pdf = generate_forensic_pdf_report("INV-ADAPT-SCALE", "2026-12-10 23:59:00", "adapted", dm, mc, ca, vr)
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
    elapsed = time.perf_counter() - t0
    print(f"PASS: Test G (3,000q/500c aliased schema adaptation + E2E + PDF in {elapsed:.3f}s, {len(pdf)} bytes)")


if __name__ == "__main__":
    test_questions_variations()
    test_centers_variations()
    test_paper_integration_variations()
    test_evidence_cryptographic_preservation()
    test_file_detection_and_fuzz()
    test_full_scale_adapted_e2e()
