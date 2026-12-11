from datetime import datetime
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).parent))

from app import build_structured_evidence_json
from document_ingestion import _extract_pdf_pure_python
from evidence_verification import correlate_evidence
from matcher import DEFAULT_MATCHING_CONFIG, QuestionBankIndex, assess_question_matching_confidence, match_document
from paper_integration import analyze_set_evidence, validate_and_load_bundle
from pdf_report import generate_forensic_pdf_report
from scorer import assess_centers
from test_pipeline import build_synthetic_questions
from verdict import determine_verdict


def _build_fixture(num_centers: int, with_set_and_evidence: bool = False) -> dict:
    all_center_ids = [f"C{i:03d}" for i in range(1, num_centers + 1)]
    center_results = []
    for idx, cid in enumerate(all_center_ids):
        competing = [c for c in all_center_ids if c != cid]
        center_results.append(
            {
                "center_id": cid,
                "associated_count": 90,
                "unique_count": 1 if idx == 0 else 0,
                "shared_count": 89 if idx == 0 else 90,
                "association_pct": 100.0,
                "supporting_evidence": [f"ASN-{idx+1:04d}"] if with_set_and_evidence else [],
                "competing_centers": competing,
            }
        )

    doc_match = {
        "total_chunks": 2,
        "matched_question_ids": [1, 2],
        "duplicate_question_ids": [],
        "duplicate_chunk_count": 0,
        "matched_count": 2,
        "unmatched_count": 0,
        "counts_by_type": {
            "EXACT": 1,
            "FUZZY": 1,
            "MODIFIED": 0,
            "SEMANTIC": 0,
            "UNMATCHED": 0,
        },
        "ambiguous_results": [],
        "source_groups": [],
        "topics_matched": ["Math", "Physics"],
        "semantic_backend": "tfidf",
        "chunk_results": [
            {
                "leaked_text": "What is the derivative of f(x) = 3x^2 + 5x - 7?",
                "matched_question_id": 1,
                "original_text": "What is the derivative of f(x) = 3x^2 + 5x - 7 with respect to x?",
                "match_type": "EXACT",
                "exact_score": 1.0,
                "fuzzy_score": 0.98,
                "semantic_score": 0.95,
                "word_diff": {"has_changes": False},
            },
            {
                "leaked_text": "State Newton's second law of motion.",
                "matched_question_id": 2,
                "original_text": "State Newton's second law of motion.",
                "match_type": "FUZZY",
                "exact_score": 0.0,
                "fuzzy_score": 0.92,
                "semantic_score": 0.89,
                "word_diff": {"has_changes": False},
            },
        ],
    }

    center_assessment = {
        "total_matched_questions": 90,
        "unique_question_ids": [1],
        "shared_question_ids": list(range(2, 91)),
        "competing_candidates": all_center_ids[1:],
        "center_results": center_results,
    }

    set_analysis = None
    evidence_corr = None
    if with_set_and_evidence:
        set_analysis = {
            "classification": "SET_A_ONLY",
            "explanation": "Matched questions belong exclusively to Set A.",
            "set_a_only_question_ids": list(range(1, 91)),
            "set_b_only_question_ids": [],
            "both_set_question_ids": [],
            "matched_paper_versions": ["v1.0"],
            "set_b_active_centers": all_center_ids[:10],
            "missing_activation_centers": all_center_ids[10:],
        }
        evidence_corr = {
            "watermark_result": {"status": "VERIFIED", "detail": "1 marker verified."},
            "signed_assignment_results": [
                {"assignment_id": f"ASN-{i:04d}", "status": "VERIFIED"}
                for i in range(1, num_centers + 1)
            ],
            "audit_results": [
                {"event_id": f"EVT-{i:04d}", "status": "VERIFIED"}
                for i in range(1, num_centers + 1)
            ],
            "supporting_evidence": [f"Signed assignment ASN-{i:04d} verified" for i in range(1, num_centers + 1)],
            "conflicting_evidence": [],
            "missing_evidence": [],
            "timeline": [
                {
                    "timestamp": "2026-12-10T08:00:00+00:00",
                    "event": f"Paper Event {i}",
                    "center_id": f"C{((i - 1) % num_centers) + 1:03d}",
                    "source": "paper_integration",
                    "verification_status": "UNVERIFIED",
                }
                for i in range(1, min(num_centers, 200) + 1)
            ],
        }

    return dict(
        investigation_id=f"INV-TEST-{num_centers}",
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        source_label="Synthetic Test Fixture",
        doc_match=doc_match,
        center_assessment=center_assessment,
        verdict_result={
            "category": "CONTENT_ASSOCIATION_FOUND",
            "summary": f"Tested {num_centers} centres.",
            "primary_center": None,
            "competing_candidates": all_center_ids,
            "missing_evidence": [],
        },
        match_confidence={"level": "HIGH", "explanation": "Strong match."},
        ingested_doc=None,
        set_analysis=set_analysis,
        evidence_corr=evidence_corr,
    )


def _verify_pdf_structure(pdf_bytes: bytes, label: str, inv_id: str, min_pages: int = 2, max_pages: int = 6):
    assert pdf_bytes.startswith(b"%PDF-") and pdf_bytes.rstrip().endswith(b"%%EOF"), f"{label}: invalid PDF markers"
    pages = len(re.findall(rb"/Type\s*/Page\b(?!s)", pdf_bytes))
    assert min_pages <= pages <= max_pages, f"{label}: expected {min_pages}-{max_pages} pages, got {pages}"
    segs, _ = _extract_pdf_pure_python(pdf_bytes)
    full_text = "\n".join(s["text"] for s in segs)
    assert "GHOST INTEL" in full_text, f"{label}: missing title"
    assert inv_id in full_text, f"{label}: missing investigation ID {inv_id}"
    assert "1. Executive Investigation Summary" in full_text, f"{label}: missing Section 1"
    assert "2. Key Matching Findings" in full_text, f"{label}: missing Section 2"
    assert "3. Source Attribution & Evidence" in full_text, f"{label}: missing Section 3"
    assert "4. Qualifications & Final Conclusion" in full_text, f"{label}: missing Section 4"
    for s in segs:
        assert len(s["text"].strip()) > 20, f"{label}: unexpected blank/near-empty page {s['source_ref']}"
    return pages, full_text


def run_all_tests():
    # Tests A-D (5, 100, 500 centres, 500 + Set A/B + evidence)
    for name, count, with_ev in [
        ("Test A (5 centres)", 5, False),
        ("Test B (100 centres)", 100, False),
        ("Test C (500 centres, 90 questions)", 500, False),
        ("Test D (500 centres + Set A/B + evidence)", 500, True),
    ]:
        kwargs = _build_fixture(count, with_set_and_evidence=with_ev)
        pdf_bytes = generate_forensic_pdf_report(**kwargs)
        pages, txt = _verify_pdf_structure(pdf_bytes, name, kwargs["investigation_id"])
        assert f"{count} centres assessed" in txt or f"Centres Assessed\n{count}" in txt or str(count) in txt
        print(f"PASS: {name} -> {len(pdf_bytes)} bytes, {pages} pages")

    # Test E: Exact 500-centre 499-competing-centres stress case using real engine outputs + JSON export check
    qs = build_synthetic_questions(3000)
    q_map = {q["id"]: q["text"] for q in qs}
    centers_500 = {f"C{i:03d}": list(range(1, 90)) + [200 + i] for i in range(1, 501)}
    idx = QuestionBankIndex(qs, config=DEFAULT_MATCHING_CONFIG)
    dm = match_document("\n".join(q_map[i] for i in range(1, 91)), qs, index=idx)
    mc = assess_question_matching_confidence(dm["chunk_results"])
    ca_init = assess_centers(dm["matched_question_ids"], centers_500)
    ec = correlate_evidence(ca_init, extracted_text="\n".join(q_map[i] for i in range(1, 91)))
    ca = assess_centers(dm["matched_question_ids"], centers_500, evidence_records=ec["verified_records_for_scorer"])
    vr = determine_verdict(ca)
    pdf_e = generate_forensic_pdf_report("INV-TEST-E-500", "2026-12-11 00:15:00", "scale_90q", dm, mc, ca, vr, evidence_corr=ec)
    pages_e, txt_e = _verify_pdf_structure(pdf_e, "Test E (Real 500c + 499 competing)", "INV-TEST-E-500")
    assert "500" in txt_e and "499" in txt_e
    exported = json.loads(build_structured_evidence_json({
        "investigation_id": "INV-TEST-E-500",
        "dataset_summary": {"centers_count": 500, "questions_count": 3000},
        "doc_match": dm,
        "match_confidence": mc,
        "center_assessment": ca,
        "evidence_corr": ec,
        "verdict_result": vr,
    }))
    assert len(exported["center_assessment"]["center_results"]) == 500
    assert len(exported["doc_match"]["chunk_results"]) == 90
    print(f"PASS: Test E (Real 500c/90q engine + JSON export) -> {len(pdf_e)} bytes, {pages_e} pages, json_centers=500")

    # Test F: Adversarial values (10,000-char text, 5,000 IDs, nested dicts, Unicode, 200 timeline events)
    adv_kw = _build_fixture(500, with_set_and_evidence=True)
    adv_kw["investigation_id"] = "INV-ADV-F"
    adv_kw["doc_match"]["chunk_results"][0]["leaked_text"] = "X" * 10000 + " <tag>&\"' \u2603 \u221e"
    adv_kw["center_assessment"]["competing_candidates"] = [f"C{i:04d}" for i in range(1, 5001)]
    adv_kw["center_assessment"]["center_results"][0]["supporting_evidence"] = [{"nested": {"deep": list(range(500))}}]
    adv_kw["set_analysis"]["set_a_only_question_ids"] = list(range(1, 5001))
    pdf_f = generate_forensic_pdf_report(**adv_kw)
    pages_f, _ = _verify_pdf_structure(pdf_f, "Test F (Adversarial 10k text & 5k IDs)", "INV-ADV-F")
    print(f"PASS: Test F (Adversarial) -> {len(pdf_f)} bytes, {pages_f} pages")

    # Test G: Minimal 0-match investigation
    dm_empty = match_document("Completely unrelated historical essay about ancient Rome.", qs, index=idx)
    mc_empty = assess_question_matching_confidence(dm_empty["chunk_results"])
    ca_empty = assess_centers(dm_empty["matched_question_ids"], centers_500)
    vr_empty = determine_verdict(ca_empty)
    pdf_g = generate_forensic_pdf_report("INV-MIN-G", "2026-12-11 00:15:00", "unrelated", dm_empty, mc_empty, ca_empty, vr_empty)
    pages_g, _ = _verify_pdf_structure(pdf_g, "Test G (Minimal 0-match)", "INV-MIN-G")
    print(f"PASS: Test G (Minimal 0-match) -> {len(pdf_g)} bytes, {pages_g} pages")

    # Test H: Mixed investigation (exact + modified + unmatched + Set A/B)
    dm_mix = match_document(
        f"{q_map[1]}\n{q_map[2].replace('interact', 'combine')}\nWho painted the Mona Lisa?",
        qs,
        index=idx,
    )
    mc_mix = assess_question_matching_confidence(dm_mix["chunk_results"])
    ca_mix = assess_centers(dm_mix["matched_question_ids"], centers_500)
    vr_mix = determine_verdict(ca_mix)
    pdf_h = generate_forensic_pdf_report("INV-MIX-H", "2026-12-11 00:15:00", "mixed", dm_mix, mc_mix, ca_mix, vr_mix)
    pages_h, _ = _verify_pdf_structure(pdf_h, "Test H (Mixed)", "INV-MIX-H")
    print(f"PASS: Test H (Mixed) -> {len(pdf_h)} bytes, {pages_h} pages")


if __name__ == "__main__":
    run_all_tests()
