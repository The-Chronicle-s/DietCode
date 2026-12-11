import base64
from datetime import datetime
import io
import json
from pathlib import Path
import re
import time
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from PIL import Image
from reportlab.pdfgen import canvas

from app import validate_centers, validate_evidence_bundle, validate_questions
from document_ingestion import ingest_document
from evidence_verification import canonicalize_payload, correlate_evidence
from matcher import (
    DEFAULT_MATCHING_CONFIG,
    QuestionBankIndex,
    assess_question_matching_confidence,
    match_document,
    split_into_chunks,
)
from paper_integration import analyze_set_evidence, validate_and_load_bundle
from pdf_report import generate_forensic_pdf_report
from scorer import assess_centers
from test_pipeline import build_synthetic_questions
from verdict import determine_verdict


def make_synthetic_pdf(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    y = 780
    for line in lines:
        if y < 60:
            c.showPage()
            y = 780
        c.drawString(50, y, line[:95])
        y -= 20
    c.save()
    return buf.getvalue()


def _make_ed25519_keypair():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pub_pem


def _sign(priv, payload: dict) -> str:
    return base64.b64encode(priv.sign(canonicalize_payload(payload))).decode("ascii")


def _build_scale_dataset(num_questions: int = 3000, num_centers: int = 500, per_paper: int = 90):
    questions = build_synthetic_questions(num_questions)
    set_a_qids = list(range(1, per_paper + 1))
    set_b_qids = list(range(per_paper + 1, 2 * per_paper + 1))

    centers = {}
    for i in range(1, num_centers + 1):
        cid = f"C{i:03d}"
        unique_q = 200 + i
        centers[cid] = set_a_qids[:89] + ([unique_q] if unique_q <= num_questions else [set_a_qids[89]])

    bundle_dict = {
        "schema_version": "1.0",
        "synthetic_test_data": True,
        "papers": [
            {
                "exam_id": "EXAM-2026-SCALE",
                "exam_session_id": "SESSION-MAIN",
                "paper_id": "PAPER-A-SCALE",
                "paper_version": "A-v1",
                "set_type": "A",
                "question_ids": set_a_qids,
                "question_count": len(set_a_qids),
                "topic_distribution": {"Math": 18, "Physics": 18, "Chemistry": 18, "Biology": 18, "Computer Science": 18},
                "generated_at": "2026-12-10T06:00:00+00:00",
                "created_at": "2026-12-10T06:00:00+00:00",
                "paper_status": "PREPARED",
            },
            {
                "exam_id": "EXAM-2026-SCALE",
                "exam_session_id": "SESSION-MAIN",
                "paper_id": "PAPER-B-SCALE",
                "paper_version": "B-v1",
                "set_type": "B",
                "question_ids": set_b_qids,
                "question_count": len(set_b_qids),
                "topic_distribution": {"Math": 18, "Physics": 18, "Chemistry": 18, "Biology": 18, "Computer Science": 18},
                "generated_at": "2026-12-10T06:05:00+00:00",
                "created_at": "2026-12-10T06:05:00+00:00",
                "paper_status": "PREPARED",
            },
        ],
        "assignments": [
            {
                "assignment_id": f"ASN-{i:04d}",
                "exam_id": "EXAM-2026-SCALE",
                "center_id": f"C{i:03d}",
                "paper_id": "PAPER-A-SCALE",
                "paper_version": "A-v1",
                "set_type": "A",
                "assigned_at": "2026-12-10T07:00:00+00:00",
                "delivery_status": "DELIVERED",
                "assignment_status": "ASSIGNED",
            }
            for i in range(1, num_centers + 1)
        ],
        "activations": [
            {
                "activation_id": f"ACT-{i:04d}",
                "exam_id": "EXAM-2026-SCALE",
                "center_id": f"C{i:03d}",
                "paper_id": "PAPER-A-SCALE",
                "paper_version": "A-v1",
                "set_type": "A",
                "activated_at": "2026-12-10T08:30:00+00:00",
                "activation_reason": "PRIMARY_SET_A_RELEASE",
                "activation_status": "ACTIVE",
                "exam_session_id": "SESSION-MAIN",
            }
            for i in range(1, num_centers + 1)
        ],
    }
    return questions, centers, bundle_dict


def run_e2e_case(
    name: str,
    raw_text: str,
    questions: list[dict],
    centers: dict,
    bundle,
    index: QuestionBankIndex,
    evidence_bundle: dict | None = None,
    ingested_doc=None,
) -> dict:
    dm = match_document(raw_text, questions, index=index, config=DEFAULT_MATCHING_CONFIG)
    mc = assess_question_matching_confidence(dm["chunk_results"], config=DEFAULT_MATCHING_CONFIG)
    sa = analyze_set_evidence(dm["matched_question_ids"], bundle) if bundle else None
    init_ca = assess_centers(dm["matched_question_ids"], centers)
    ec = correlate_evidence(
        center_assessment=init_ca,
        paper_bundle=bundle,
        extracted_text=raw_text,
        ingested_doc=ingested_doc,
        evidence_bundle=evidence_bundle,
        investigated_at="2026-12-10T12:00:00+00:00",
    )
    ca = assess_centers(
        dm["matched_question_ids"],
        centers,
        evidence_records=ec["verified_records_for_scorer"],
    )
    vr = determine_verdict(ca)
    if ec["has_conflicts"] and vr["category"] == "CORROBORATED_CENTRE_ASSOCIATION":
        vr = {
            "category": "CONTENT_ASSOCIATION_FOUND",
            "summary": "Conflicting independent evidence detected.",
            "primary_center": None,
            "competing_candidates": vr["competing_candidates"],
            "missing_evidence": ec["missing_evidence"],
        }
    pdf = generate_forensic_pdf_report(
        investigation_id=f"INV-{name}",
        generated_at="2026-12-10 12:00:00",
        source_label=ingested_doc.filename if ingested_doc else "Direct Text",
        doc_match=dm,
        match_confidence=mc,
        center_assessment=ca,
        verdict_result=vr,
        set_analysis=sa,
        ingested_doc=ingested_doc,
        evidence_corr=ec,
        paper_bundle=bundle,
    )
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF"), f"{name}: invalid PDF"
    page_count = len(re.findall(rb"/Type\s*/Page\b(?!s)", pdf))
    assert 2 <= page_count <= 6, f"{name}: expected compact 2-6 pages, got {page_count}"
    return {"dm": dm, "ca": ca, "vr": vr, "sa": sa, "ec": ec, "pdf": pdf, "pages": page_count}


def main():
    # 1. Chunking & layout robustness (numbering + option filtering + page markers)
    sample_doc_text = (
        "Page 1 of 3\n"
        "WM-C003-2026\n"
        "Q1. What is the derivative of f(x) = 3x^2 + 5x - 7?\n"
        "A) 6x + 5\n"
        "B) 3x + 5\n"
        "(c) 6x - 7\n"
        "2. State Newton's second law of motion.\n"
    )
    chunks = split_into_chunks(sample_doc_text)
    assert len(chunks) == 2, f"Expected 2 question chunks, got {chunks}"
    assert chunks[0].startswith("What is the derivative"), chunks
    assert chunks[1].startswith("State Newton"), chunks
    print("PASS: Layout chunking filters options, page markers, watermarks, and strips Q-prefixes")

    # 2. Evidence bundle validator
    assert validate_evidence_bundle([]) is not None
    assert validate_evidence_bundle({"signed_assignments": "bad"}) is not None
    assert validate_evidence_bundle({"trusted_public_key": None, "signed_assignments": [], "audit_events": []}) is None
    print("PASS: validate_evidence_bundle rejects malformed structures and accepts valid dict")

    # 3. Build 3,000-question, 500-centre scale dataset & benchmark
    t0 = time.perf_counter()
    questions, centers, bundle_dict = _build_scale_dataset(3000, 500, 90)
    assert validate_questions(questions) is None
    assert validate_centers(centers) is None
    bundle = validate_and_load_bundle(
        bundle_dict,
        known_question_ids={q["id"] for q in questions},
        known_center_ids=set(centers.keys()),
    )
    t_validate = time.perf_counter() - t0

    t1 = time.perf_counter()
    index = QuestionBankIndex(questions, config=DEFAULT_MATCHING_CONFIG)
    t_index = time.perf_counter() - t1
    q_map = {q["id"]: q["text"] for q in questions}

    priv, pub_pem = _make_ed25519_keypair()
    sa_payload = {
        "assignment_id": "ASN-0003",
        "exam_id": "EXAM-2026-SCALE",
        "exam_session_id": "SESSION-MAIN",
        "center_id": "C003",
        "paper_id": "PAPER-A-SCALE",
        "paper_version": "A-v1",
        "set_type": "A",
        "assigned_at": "2026-12-10T07:00:00+00:00",
    }
    ev_payload = {
        "event_id": "EVT-0003",
        "event_type": "PAPER_ASSIGNED",
        "exam_id": "EXAM-2026-SCALE",
        "center_id": "C003",
        "paper_id": "PAPER-A-SCALE",
        "paper_version": "A-v1",
        "set_type": "A",
        "actor_id": "scheduler",
        "timestamp": "2026-12-10T07:00:00+00:00",
        "assignment_id": "ASN-0003",
    }
    valid_evidence = {
        "trusted_public_key": pub_pem,
        "signed_assignments": [{"payload": sa_payload, "signature": _sign(priv, sa_payload)}],
        "watermark_registry": [
            {
                "watermark_id": "WM-C003-2026",
                "exam_id": "EXAM-2026-SCALE",
                "paper_id": "PAPER-A-SCALE",
                "paper_version": "A-v1",
                "center_id": "C003",
                "set_type": "A",
                "assignment_id": "ASN-0003",
            }
        ],
        "audit_events": [{"payload": ev_payload, "signature": _sign(priv, ev_payload)}],
    }

    # 8 End-to-End Scenarios
    s1 = run_e2e_case("S1-CleanExact", "\n".join(q_map[i] for i in range(1, 11)), questions, centers, bundle, index)
    assert s1["sa"]["classification"] == "SET_A_MATCH"

    s2 = run_e2e_case("S2-MixedAB", f"{q_map[1]}\n{q_map[95]}", questions, centers, bundle, index)
    assert s2["sa"]["classification"] == "BOTH_SET_MATCH"

    s3 = run_e2e_case(
        "S3-Modified",
        q_map[1].replace("interact", "combine") + "\n" + q_map[2].replace("measuring", "evaluating"),
        questions, centers, bundle, index,
    )
    assert s3["dm"]["matched_count"] >= 1

    s4 = run_e2e_case("S4-Partial5Q", "\n".join(q_map[i] for i in range(1, 6)), questions, centers, bundle, index)
    assert s4["dm"]["matched_count"] == 5

    s5 = run_e2e_case(
        "S5-Fabricated",
        "Explain the treaty of Westphalia.\nWho painted the Mona Lisa in Renaissance Italy?",
        questions, centers, bundle, index,
    )
    assert s5["vr"]["category"] == "NO_MATCH_FOUND"

    s6 = run_e2e_case(
        "S6-Corroborated",
        f"{q_map[1]}\n{q_map[203]}\nWM-C003-2026",
        questions, centers, bundle, index, evidence_bundle=valid_evidence,
    )
    assert s6["vr"]["category"] == "CORROBORATED_CENTRE_ASSOCIATION"
    assert s6["vr"]["primary_center"] == "C003"

    conflict_evidence = dict(valid_evidence)
    conflict_evidence["watermark_registry"] = [
        {
            "watermark_id": "WM-C009-2026",
            "exam_id": "EXAM-2026-SCALE",
            "paper_id": "PAPER-A-SCALE",
            "paper_version": "A-v1",
            "center_id": "C009",
            "set_type": "A",
            "assignment_id": "ASN-0009",
        }
    ]
    s7 = run_e2e_case(
        "S7-Conflict",
        f"{q_map[1]}\n{q_map[203]}\nWM-C009-2026",
        questions, centers, bundle, index, evidence_bundle=conflict_evidence,
    )
    assert s7["ec"]["has_conflicts"] is True
    assert s7["vr"]["category"] != "CORROBORATED_CENTRE_ASSOCIATION"

    t2 = time.perf_counter()
    full_pdf_bytes = make_synthetic_pdf([q_map[i] for i in range(1, 91)])
    ing_full = ingest_document("scale_90q_leak.pdf", full_pdf_bytes)
    s8 = run_e2e_case(
        "S8-Scale3000Q500C",
        ing_full.extracted_text + "\nWM-C003-2026",
        questions, centers, bundle, index, evidence_bundle=valid_evidence, ingested_doc=ing_full,
    )
    t_e2e_scale = time.perf_counter() - t2

    print(
        f"PASS: All 8 E2E scenarios passed! "
        f"Scale benchmarks -> validate={t_validate:.3f}s, index_3000q={t_index:.3f}s, "
        f"e2e_90q_500c_pdf={t_e2e_scale:.3f}s, pdf_bytes={len(s8['pdf'])}, pdf_pages={s8['pages']}"
    )


if __name__ == "__main__":
    main()
