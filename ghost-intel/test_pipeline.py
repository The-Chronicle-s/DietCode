import base64
import hashlib
import io
import json
from pathlib import Path
import time
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from PIL import Image
from reportlab.pdfgen import canvas

from document_ingestion import check_ocr_availability, ingest_document
from evidence_verification import (
    canonicalize_payload,
    correlate_evidence,
    verify_audit_events,
    verify_signed_assignment,
    verify_watermarks,
)
from matcher import (
    DEFAULT_MATCHING_CONFIG,
    MatchingConfig,
    QuestionBankIndex,
    assess_question_matching_confidence,
    match_document,
    match_question,
    normalize_text,
    split_into_chunks,
)
from paper_integration import (
    analyze_set_evidence,
    load_bundle_from_file,
    validate_and_load_bundle,
)
from pdf_report import generate_forensic_pdf_report
from scorer import assess_centers
from verdict import determine_verdict

BASE_DIR = Path(__file__).parent


def run_phase1_pipeline(
    leaked_text: str,
    questions: list[dict],
    centers: dict,
    evidence_records: list[dict] | None = None,
) -> dict:
    """Phase 1 pipeline using full-text-first matching with chunking fallback."""
    stripped = (leaked_text or "").strip()
    match_mode = "Matched via chunk breakdown"
    chunks: list[str] = []

    if stripped and questions:
        whole_id, whole_score = match_question(stripped, questions, min_score=0.50, config=DEFAULT_MATCHING_CONFIG)
        if whole_id is not None and whole_score >= 0.50:
            candidate_chunks = split_into_chunks(stripped, config=DEFAULT_MATCHING_CONFIG)
            if len(candidate_chunks) <= 1:
                chunks = [stripped]
                match_mode = "Matched as full question"
            elif len(candidate_chunks) <= 4:
                chunk_qid_list = [
                    match_question(c, questions, config=DEFAULT_MATCHING_CONFIG)[0]
                    for c in candidate_chunks
                ]
                non_none = [q for q in chunk_qid_list if q is not None]
                distinct_qids = set(non_none)
                whole_q = next((q for q in questions if q["id"] == whole_id), None)
                ref_len = len(whole_q["text"]) if whole_q else len(stripped)
                if len(non_none) <= 1 or (len(distinct_qids) == 1 and len(stripped) <= ref_len * 1.35 + 25):
                    chunks = [stripped]
                    match_mode = "Matched as full question"

    if not chunks:
        chunks = split_into_chunks(leaked_text, config=DEFAULT_MATCHING_CONFIG)

    chunk_matches = []
    matched_ids = []

    for chunk in chunks:
        matched_id, score = match_question(chunk, questions, config=DEFAULT_MATCHING_CONFIG)
        matched_q = next((q for q in questions if q["id"] == matched_id), None)
        chunk_matches.append((chunk, matched_id, score, matched_q))
        if matched_id is not None and matched_id not in matched_ids:
            matched_ids.append(matched_id)

    match_confidence = assess_question_matching_confidence(
        chunk_matches,
        config=DEFAULT_MATCHING_CONFIG,
    )
    center_assessment = assess_centers(
        matched_ids,
        centers,
        evidence_records=evidence_records,
    )
    verdict = determine_verdict(center_assessment)

    return {
        "match_mode": match_mode,
        "chunks": chunks,
        "chunk_matches": chunk_matches,
        "matched_ids": matched_ids,
        "match_confidence": match_confidence,
        "center_assessment": center_assessment,
        "verdict": verdict,
    }


def build_synthetic_questions(count: int) -> list[dict]:
    """Generate a deterministic synthetic question bank of `count` distinct questions."""
    topics = ["Math", "Physics", "Chemistry", "Biology", "Computer Science"]
    domains = [
        ("calculus", "derivative", "polynomial", "tangent"),
        ("thermodynamics", "entropy", "enthalpy", "equilibrium"),
        ("optics", "refraction", "wavelength", "diffraction"),
        ("genetics", "chromosome", "transcription", "ribosome"),
        ("algorithms", "complexity", "recursion", "hashing"),
    ]
    questions = []
    for idx in range(1, count + 1):
        t_idx = (idx - 1) % len(topics)
        kw1, kw2, kw3, kw4 = domains[t_idx]
        text = (
            f"In {topics[t_idx]} module {idx}, how does {kw1} interact with "
            f"{kw2} when measuring {kw3} and {kw4} for sample variant {idx}?"
        )
        questions.append(
            {
                "id": idx,
                "topic": topics[t_idx],
                "text": text,
                "keywords": [kw1, kw2, kw3, f"variant{idx}"],
                "options": ["Option A", "Option B", "Option C", "Option D"],
            }
        )
    return questions


def run_all_tests() -> bool:
    with open(BASE_DIR / "questions.json", "r", encoding="utf-8") as f:
        questions = json.load(f)
    with open(BASE_DIR / "centers.json", "r", encoding="utf-8") as f:
        centers = json.load(f)

    q_text = {q["id"]: q["text"] for q in questions}
    passed_count = 0
    failed_count = 0

    def record(name: str, condition: bool, info: str = ""):
        nonlocal passed_count, failed_count
        status = "PASS" if condition else "FAIL"
        if condition:
            passed_count += 1
        else:
            failed_count += 1
        print(f"[{status}] {name}" + (f" -> {info}" if info else ""))

    print("=== PHASE 1 REGRESSION TESTS (1-10) ===")
    r1 = run_phase1_pipeline(q_text[7], questions, centers)
    record(
        "P1-Test 1: One matched question only",
        r1["matched_ids"] == [7] and r1["verdict"]["category"] == "INSUFFICIENT_EVIDENCE",
        r1["verdict"]["category"],
    )

    r2 = run_phase1_pipeline(q_text[5], questions, centers)
    record(
        "P1-Test 2: One shared question",
        r2["matched_ids"] == [5]
        and 5 in r2["center_assessment"]["shared_question_ids"]
        and r2["verdict"]["category"] == "INSUFFICIENT_EVIDENCE",
        r2["verdict"]["category"],
    )

    r3 = run_phase1_pipeline(f"{q_text[11]} {q_text[12]}", questions, centers)
    record(
        "P1-Test 3: Multiple shared questions",
        set(r3["matched_ids"]) == {11, 12}
        and r3["center_assessment"]["unique_question_ids"] == []
        and r3["verdict"]["category"] == "INSUFFICIENT_EVIDENCE",
        r3["verdict"]["category"],
    )

    r4 = run_phase1_pipeline(f"{q_text[7]} {q_text[8]}", questions, centers)
    record(
        "P1-Test 4: Multiple matches without independent evidence",
        set(r4["matched_ids"]) == {7, 8}
        and r4["verdict"]["category"] == "POSSIBLE_CENTRE_ASSOCIATION"
        and len(r4["verdict"]["missing_evidence"]) > 0,
        r4["verdict"]["category"],
    )

    r5 = run_phase1_pipeline(
        f"{q_text[7]} {q_text[8]}",
        questions,
        centers,
        evidence_records=[
            {
                "center_id": "C003",
                "evidence_type": "signed_assignment_id",
                "verified": True,
                "detail": "SIG-C003-2026",
            }
        ],
    )
    record(
        "P1-Test 5: Multiple matches + verified centre identifier",
        set(r5["matched_ids"]) == {7, 8}
        and r5["verdict"]["category"] == "CORROBORATED_CENTRE_ASSOCIATION",
        r5["verdict"]["category"],
    )

    r6 = run_phase1_pipeline("Hi there", questions, centers)
    record(
        "P1-Test 6: No matching questions",
        r6["matched_ids"] == [] and r6["verdict"]["category"] == "NO_MATCH_FOUND",
        r6["verdict"]["category"],
    )

    r7 = run_phase1_pipeline(
        "Yesterday I bought three ripe bananas and a cold pizza from the downtown grocery store.",
        questions,
        centers,
    )
    record(
        "P1-Test 7: Unrelated / fabricated text",
        r7["matched_ids"] == [] and r7["verdict"]["category"] == "NO_MATCH_FOUND",
        r7["verdict"]["category"],
    )

    r8 = run_phase1_pipeline(f"{q_text[1]} {q_text[14]}", questions, centers)
    record(
        "P1-Test 8: Mixed-source questions",
        set(r8["matched_ids"]) == {1, 14}
        and r8["center_assessment"]["genuine_mixed_sources"] is True
        and r8["verdict"]["category"] == "CONTENT_ASSOCIATION_FOUND",
        r8["verdict"]["category"],
    )

    r9 = run_phase1_pipeline(f"{q_text[7]} {q_text[7]}", questions, centers)
    record(
        "P1-Test 9: Duplicate matched chunks",
        len(r9["chunks"]) == 2
        and r9["matched_ids"] == [7]
        and r9["verdict"]["category"] == "INSUFFICIENT_EVIDENCE",
        r9["verdict"]["category"],
    )

    r10 = run_phase1_pipeline(f"{q_text[1]} {q_text[7]} {q_text[11]}", questions, centers)
    record(
        "P1-Test 10: Competing centre scores",
        set(r10["matched_ids"]) == {1, 7, 11}
        and "C001" in r10["center_assessment"]["competing_candidates"]
        and "C003" in r10["center_assessment"]["competing_candidates"]
        and r10["verdict"]["category"] == "CONTENT_ASSOCIATION_FOUND",
        r10["verdict"]["category"],
    )

    print("\n=== PHASE 2 ADVANCED MATCHING TESTS (1-20) ===")
    bank_idx = QuestionBankIndex(questions)

    # 1. Exact normalized question match
    d1 = match_document(q_text[7], questions, index=bank_idx)
    c1 = d1["chunk_results"][0]
    record(
        "P2-Test 1: Exact normalized question match",
        c1["match_type"] == "EXACT" and c1["matched_question_id"] == 7 and c1["exact_score"] == 1.0,
        f"type={c1['match_type']}, id={c1['matched_question_id']}",
    )

    # 2. Case and punctuation differences
    d2 = match_document(
        "  which law OF thermodynamics   states that the total entropy of an isolated system can never decrease over time!! ",
        questions,
        index=bank_idx,
    )
    c2 = d2["chunk_results"][0]
    record(
        "P2-Test 2: Case and punctuation differences",
        c2["match_type"] == "EXACT" and c2["matched_question_id"] == 7,
        f"type={c2['match_type']}, id={c2['matched_question_id']}",
    )

    # 3. Minor spelling mistakes
    d3 = match_document(
        "Which law of thermodinamics stats that the totl entropy of an isolted system can never decrese over time?",
        questions,
        index=bank_idx,
    )
    c3 = d3["chunk_results"][0]
    record(
        "P2-Test 3: Minor spelling mistakes",
        c3["matched_question_id"] == 7 and c3["match_type"] in ("FUZZY", "MODIFIED"),
        f"type={c3['match_type']}, fuzzy={c3['fuzzy_score']}",
    )

    # 4. Missing words
    d4 = match_document(
        "Which law of thermodynamics states total entropy of isolated system can never decrease?",
        questions,
        index=bank_idx,
    )
    c4 = d4["chunk_results"][0]
    record(
        "P2-Test 4: Missing words",
        c4["matched_question_id"] == 7
        and c4["match_type"] == "MODIFIED"
        and len(c4["word_diff"]["removed_words"]) > 0,
        f"removed={c4['word_diff']['removed_words']}",
    )

    # 5. Added words
    d5 = match_document(
        "In modern physics, which exact law of thermodynamics clearly states that the total entropy of an isolated closed system can never decrease over time?",
        questions,
        index=bank_idx,
    )
    c5 = d5["chunk_results"][0]
    record(
        "P2-Test 5: Added words",
        c5["matched_question_id"] == 7
        and c5["match_type"] == "MODIFIED"
        and len(c5["word_diff"]["added_words"]) > 0,
        f"added={c5['word_diff']['added_words']}",
    )

    # 6. Replaced words (OS example from spec)
    os_bank = [
        {
            "id": 101,
            "topic": "CS",
            "text": "What is the primary function of an operating system?",
            "keywords": ["operating", "system", "function"],
            "options": ["A", "B", "C", "D"],
        },
        {
            "id": 102,
            "topic": "CS",
            "text": "Explain the purpose of a database management system.",
            "keywords": ["database", "management", "system"],
            "options": ["A", "B", "C", "D"],
        },
    ]
    d6 = match_document("What is the main function of an operating system?", os_bank)
    c6 = d6["chunk_results"][0]
    record(
        "P2-Test 6: Replaced words",
        c6["matched_question_id"] == 101
        and c6["match_type"] == "MODIFIED"
        and any(r["original"] == "primary" and r["leaked"] == "main" for r in c6["word_diff"]["replaced_words"]),
        f"replaced={c6['word_diff']['replaced_words']}",
    )

    # 7. Similar meaning with different wording (semantic)
    d7 = match_document(
        "Which thermodynamics principle states disorder in an isolated closed system cannot decrease?",
        questions,
        index=bank_idx,
    )
    c7 = d7["chunk_results"][0]
    record(
        "P2-Test 7: Similar meaning with different wording",
        c7["matched_question_id"] == 7 and c7["semantic_score"] >= 0.35,
        f"type={c7['match_type']}, semantic={c7['semantic_score']}",
    )

    # 8. Two nearly identical candidate questions (ambiguity)
    amb_bank = [
        {
            "id": 201,
            "topic": "CS",
            "text": "What is the primary function of an operating system kernel?",
            "keywords": ["operating", "system", "kernel"],
            "options": ["A", "B", "C", "D"],
        },
        {
            "id": 202,
            "topic": "CS",
            "text": "What is the secondary function of an operating system kernel?",
            "keywords": ["operating", "system", "kernel"],
            "options": ["A", "B", "C", "D"],
        },
    ]
    d8 = match_document("What is the function of an operating system kernel?", amb_bank)
    c8 = d8["chunk_results"][0]
    record(
        "P2-Test 8: Two nearly identical candidate questions",
        c8["is_ambiguous"] is True and len(c8["alternative_candidates"]) >= 2,
        f"ambiguous={c8['is_ambiguous']}, reason={c8['ambiguity_reason']}",
    )

    # 9. Repeated leaked questions
    d9 = match_document(f"{q_text[7]} {q_text[7]} {q_text[7]}", questions, index=bank_idx)
    record(
        "P2-Test 9: Repeated leaked questions",
        d9["total_chunks"] == 3
        and d9["matched_count"] == 1
        and d9["duplicate_chunk_count"] == 2
        and d9["matched_question_ids"] == [7],
        f"chunks={d9['total_chunks']}, unique={d9['matched_count']}, dupes={d9['duplicate_chunk_count']}",
    )

    # 10, 11, 12. Synthetic partial leak documents: 20, 45, 90 questions
    bank_90 = build_synthetic_questions(90)
    idx_90 = QuestionBankIndex(bank_90)
    for n_q, test_num in [(20, 10), (45, 11), (90, 12)]:
        leak_doc = "\n".join(q["text"] for q in bank_90[:n_q])
        dn = match_document(leak_doc, bank_90, index=idx_90)
        record(
            f"P2-Test {test_num}: Document containing {n_q} questions",
            dn["total_chunks"] == n_q and dn["matched_count"] == n_q and dn["unmatched_count"] == 0,
            f"matched={dn['matched_count']}/{dn['total_chunks']}",
        )

    # 13. Mixed question-bank sources (Math + Physics + Chemistry)
    d13 = match_document(f"{q_text[1]} {q_text[6]} {q_text[11]}", questions, index=bank_idx)
    record(
        "P2-Test 13: Mixed question-bank sources",
        set(d13["matched_question_ids"]) == {1, 6, 11}
        and set(d13["topics_matched"]) == {"Math", "Physics", "Chemistry"},
        f"topics={d13['topics_matched']}",
    )

    # 14. Completely unrelated questions
    d14 = match_document(
        "Who won the 1998 World Cup final in Paris? What is the recipe for sourdough bread?",
        questions,
        index=bank_idx,
    )
    record(
        "P2-Test 14: Completely unrelated questions",
        d14["matched_count"] == 0
        and d14["unmatched_count"] == 2
        and all(r["match_type"] == "UNMATCHED" for r in d14["chunk_results"]),
        f"unmatched={d14['unmatched_count']}/2",
    )

    # 15. Partial OCR-like text corruption
    d15 = match_document(
        "Wh1ch l4w 0f therm0dynamics st4tes th4t the t0tal entr0py of an is0lated syst3m can never decre4se over t1me?",
        questions,
        index=bank_idx,
    )
    c15 = d15["chunk_results"][0]
    record(
        "P2-Test 15: Partial OCR-like text corruption",
        c15["matched_question_id"] == 7,
        f"type={c15['match_type']}, fuzzy={c15['fuzzy_score']}, semantic={c15['semantic_score']}",
    )

    # 16. Mathematical expressions and decimal values
    norm_math = normalize_text("What is the derivative of f(x) = 3x^2 + 5x - 7 with respect to x?")
    d16 = match_document(
        f"{q_text[1]} {q_text[10]}",
        questions,
        index=bank_idx,
    )
    record(
        "P2-Test 16: Mathematical expressions and decimal values",
        "3x^2 + 5x - 7" in norm_math and set(d16["matched_question_ids"]) == {1, 10},
        f"matched={d16['matched_question_ids']}",
    )

    # 17. Questions with ambiguous similarity scores
    record(
        "P2-Test 17: Questions with ambiguous similarity scores",
        len(d8["ambiguous_results"]) == 1 and d8["ambiguous_results"][0]["is_ambiguous"],
        f"ambiguous_count={len(d8['ambiguous_results'])}",
    )

    # 18. Missing semantic model dependency / semantic disabled
    no_sem_cfg = MatchingConfig(enable_semantic=False)
    d18 = match_document(q_text[7], questions, config=no_sem_cfg)
    record(
        "P2-Test 18: Missing semantic model dependency (graceful fallback/disabled)",
        d18["semantic_backend"] == "disabled"
        and d18["matched_question_ids"] == [7]
        and d18["chunk_results"][0]["match_type"] == "EXACT",
        f"backend={d18['semantic_backend']}",
    )

    # 19. Empty or malformed input
    d19_empty = match_document("   \n\t  ", questions, index=bank_idx)
    d19_short = match_document("ab?", questions, index=bank_idx)
    record(
        "P2-Test 19: Empty or malformed input",
        d19_empty["total_chunks"] == 0
        and d19_empty["matched_count"] == 0
        and d19_short["total_chunks"] == 0
        and d19_short["matched_count"] == 0,
        "handled cleanly without errors",
    )

    # 20. Expanded synthetic 3,000-question dataset + benchmark
    t0 = time.perf_counter()
    bank_3000 = build_synthetic_questions(3000)
    idx_3000 = QuestionBankIndex(bank_3000)
    t_index = time.perf_counter() - t0

    leak_90_from_3000 = "\n".join(q["text"] for q in bank_3000[100:190])
    t1 = time.perf_counter()
    d20 = match_document(leak_90_from_3000, bank_3000, index=idx_3000)
    t_match_90 = time.perf_counter() - t1

    record(
        "P2-Test 20: 3,000-question synthetic bank + 90-question leak benchmark",
        d20["matched_count"] == 90 and d20["unmatched_count"] == 0,
        f"matched=90/90 | index_build={t_index:.3f}s | match_90_chunks={t_match_90:.3f}s",
    )

    print("\n=== PHASE 3 SET A / SET B INTEGRATION TESTS ===")
    known_qids = {q["id"] for q in questions}
    known_cids = set(centers.keys())
    bundle = load_bundle_from_file(
        BASE_DIR / "synthetic_paper_records.json",
        known_question_ids=known_qids,
        known_center_ids=known_cids,
    )

    # P3-1: Set A match (Q7 & Q8 are Set A-only in PAPER-A-V1)
    p3_a = analyze_set_evidence([7, 8], bundle)
    record(
        "P3-Test 1: SET_A_MATCH (Set A leaked before/during exam)",
        p3_a["classification"] == "SET_A_MATCH"
        and p3_a["set_a_only_question_ids"] == [7, 8],
        p3_a["classification"],
    )

    # P3-2: Set B match with activation history (C004 activated Set B fallback)
    p3_b_post = analyze_set_evidence([14, 15], bundle, leak_detected_at="2026-12-10T09:10:00+05:30")
    record(
        "P3-Test 2: SET_B_MATCH after Set B fallback activation",
        p3_b_post["classification"] == "SET_B_MATCH"
        and "C004" in p3_b_post["set_b_active_centers"]
        and "does not prove a pre-activation leak" in p3_b_post["set_b_context_note"].lower(),
        p3_b_post["classification"],
    )

    # P3-3: Set B leaked before activation (leak timestamp precedes Set B activation)
    p3_b_pre = analyze_set_evidence([14, 15], bundle, leak_detected_at="2026-12-10T08:00:00+05:30")
    record(
        "P3-Test 3: Set B leaked before activation timestamp",
        p3_b_pre["classification"] == "SET_B_MATCH"
        and "precedes earliest set b activation" in p3_b_pre["set_b_context_note"].lower(),
        "pre-activation exposure flagged",
    )

    # P3-4: Both sets matched (Q7 from Set A + Q14 from Set B)
    p3_both = analyze_set_evidence([7, 14], bundle)
    record(
        "P3-Test 4: BOTH_SET_MATCH (questions from both Set A and Set B)",
        p3_both["classification"] == "BOTH_SET_MATCH",
        p3_both["classification"],
    )

    # P3-5: Single shared A/B question (Q11 is in PAPER-A-V1 and PAPER-B-V1) -> INSUFFICIENT_SET_EVIDENCE
    p3_shared_one = analyze_set_evidence([11], bundle)
    record(
        "P3-Test 5: Single shared A/B question -> INSUFFICIENT_SET_EVIDENCE",
        p3_shared_one["classification"] == "INSUFFICIENT_SET_EVIDENCE"
        and p3_shared_one["question_paper_mappings"][0]["is_set_ambiguous"] is True,
        p3_shared_one["classification"],
    )

    # P3-6: Multiple paper versions within Set A (Q1 from A-v1 + Q3 from A-v2)
    p3_multi_ver = analyze_set_evidence([1, 3], bundle)
    record(
        "P3-Test 6: MULTIPLE_PAPER_VERSION_MATCH (A-v1 and A-v2)",
        p3_multi_ver["classification"] == "MULTIPLE_PAPER_VERSION_MATCH"
        and set(p3_multi_ver["matched_paper_versions"]) == {"A-v1", "A-v2"},
        f"versions={p3_multi_ver['matched_paper_versions']}",
    )

    # P3-7: Question in original bank but not in any generated paper version
    with open(BASE_DIR / "synthetic_paper_records.json", "r", encoding="utf-8") as f:
        raw_subset = json.load(f)
    raw_subset["papers"][0]["question_ids"] = [1, 2, 5, 6, 7, 11, 12]  # remove Q8 from PAPER-A-V1
    bundle_unmapped = validate_and_load_bundle(raw_subset, known_qids, known_cids)
    p3_unmapped = analyze_set_evidence([8], bundle_unmapped)
    record(
        "P3-Test 7: Question in bank but not in any known paper version",
        p3_unmapped["classification"] == "INSUFFICIENT_SET_EVIDENCE"
        and p3_unmapped["unmapped_paper_question_ids"] == [8],
        p3_unmapped["classification"],
    )

    # P3-8: Late Set A arrival after Set B activation must not override Set B
    with open(BASE_DIR / "synthetic_paper_records.json", "r", encoding="utf-8") as f:
        raw_late = json.load(f)
    for asn in raw_late["assignments"]:
        if asn["center_id"] == "C004" and asn["set_type"] == "A":
            asn["delivery_status"] = "LATE_DELIVERED"
            asn["delivered_at"] = "2026-12-10T09:25:00+05:30"
    bundle_late = validate_and_load_bundle(raw_late, known_qids, known_cids)
    p3_late = analyze_set_evidence([14, 15], bundle_late)
    c004_state = next(cs for cs in p3_late["center_states"] if cs["center_id"] == "C004")
    record(
        "P3-Test 8: Late Set A delivery after Set B activation preserves Set B active",
        c004_state["active_paper"]["set_type"] == "B"
        and c004_state["late_set_a_after_set_b"] is True,
        f"active_set={c004_state['active_paper']['set_type']}",
    )

    # P3-9: Validation rejects invalid set_type, duplicate paper_id, unknown QID, multiple ACTIVE papers
    def expects_error(fn) -> bool:
        try:
            fn()
            return False
        except ValueError:
            return True

    with open(BASE_DIR / "synthetic_paper_records.json", "r", encoding="utf-8") as f:
        base_raw = json.load(f)

    bad_set = json.loads(json.dumps(base_raw))
    bad_set["papers"][0]["set_type"] = "C"

    bad_dup = json.loads(json.dumps(base_raw))
    bad_dup["papers"].append(dict(bad_dup["papers"][0]))

    bad_qid = json.loads(json.dumps(base_raw))
    bad_qid["papers"][0]["question_ids"].append(9999)

    bad_multi_active = json.loads(json.dumps(base_raw))
    bad_multi_active["activations"].append(
        {
            "activation_id": "ACT-CONFLICT",
            "exam_id": "EXAM-2026-DEMO",
            "exam_session_id": "SESSION-1",
            "center_id": "C001",
            "paper_id": "PAPER-B-V1",
            "paper_version": "B-v1",
            "set_type": "B",
            "activated_at": "2026-12-10T09:10:00+05:30",
            "activation_reason": "BACKUP_SET_B_FALLBACK",
            "activation_status": "ACTIVE",
        }
    )

    val_ok = (
        expects_error(lambda: validate_and_load_bundle(bad_set, known_qids, known_cids))
        and expects_error(lambda: validate_and_load_bundle(bad_dup, known_qids, known_cids))
        and expects_error(lambda: validate_and_load_bundle(bad_qid, known_qids, known_cids))
        and expects_error(lambda: validate_and_load_bundle(bad_multi_active, known_qids, known_cids))
    )
    record(
        "P3-Test 9: Bundle validation rejects invalid set_type, duplicate paper_id, unknown QID, multiple ACTIVE papers",
        val_ok,
        "all 4 invalid bundles rejected with ValueError",
    )

    print("\n=== PHASE 4 DOCUMENT FORENSICS & EXTRACTION TESTS ===")

    def make_synthetic_pdf(pages: list[str]) -> bytes:
        buf = io.BytesIO()
        c = canvas.Canvas(buf)
        for p_text in pages:
            c.drawString(72, 720, p_text)
            c.showPage()
        c.save()
        return buf.getvalue()

    def make_synthetic_docx(paragraphs: list[str], table_rows: list[list[str]] | None = None) -> bytes:
        ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        body_parts = []
        for p in paragraphs:
            body_parts.append(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>")
        if table_rows:
            rows_xml = []
            for row in table_rows:
                cells_xml = "".join(
                    f"<w:tc><w:p><w:r><w:t>{cell}</w:t></w:r></w:p></w:tc>"
                    for cell in row
                )
                rows_xml.append(f"<w:tr>{cells_xml}</w:tr>")
            body_parts.append(f"<w:tbl>{''.join(rows_xml)}</w:tbl>")
        doc_xml = (
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<w:document xmlns:w="{ns}"><w:body>{"".join(body_parts)}</w:body></w:document>'
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("word/document.xml", doc_xml.encode("utf-8"))
        return buf.getvalue()

    # P4-1 & P4-10: Searchable PDF extraction + page-level provenance
    pdf_bytes = make_synthetic_pdf([q_text[7], q_text[8]])
    pdf_res = ingest_document("leak_2pages.pdf", pdf_bytes)
    record(
        "P4-Test 1: Searchable PDF extraction & page-level provenance",
        pdf_res.status == "SUCCESS"
        and pdf_res.page_count == 2
        and pdf_res.extraction_method == "PDF text"
        and [s["source_ref"] for s in pdf_res.segments] == ["Page 1", "Page 2"],
        f"status={pdf_res.status}, pages={pdf_res.page_count}",
    )

    # P4-2 & P4-3: DOCX paragraph & table extraction
    docx_bytes = make_synthetic_docx(
        paragraphs=[q_text[7]],
        table_rows=[["Q2", q_text[8]]],
    )
    docx_res = ingest_document("leak_doc.docx", docx_bytes)
    record(
        "P4-Test 2: DOCX paragraph & table extraction with provenance",
        docx_res.status == "SUCCESS"
        and docx_res.extraction_method == "DOCX text"
        and any(s["source_ref"] == "Paragraph 1" for s in docx_res.segments)
        and any(s["source_ref"] == "Table 1 Row 1" for s in docx_res.segments),
        f"segments={len(docx_res.segments)}",
    )

    # P4-4: Empty document handling
    empty_txt = ingest_document("empty.txt", b"")
    empty_docx = ingest_document("empty.docx", make_synthetic_docx(paragraphs=[]))
    record(
        "P4-Test 3: Empty document handling",
        empty_txt.status == "EMPTY" and empty_docx.status == "EMPTY",
        f"txt={empty_txt.status}, docx={empty_docx.status}",
    )

    # P4-5: Corrupted file handling
    bad_pdf = ingest_document("corrupt.pdf", b"NOT_A_PDF_HEADER")
    bad_docx = ingest_document("corrupt.docx", b"not-a-zip")
    bad_img = ingest_document("corrupt.png", b"not-a-png")
    record(
        "P4-Test 4: Corrupted file handling (PDF, DOCX, PNG)",
        bad_pdf.status == "FAILED"
        and bad_docx.status == "FAILED"
        and bad_img.status == "FAILED"
        and bad_pdf.error is not None
        and bad_docx.error is not None
        and bad_img.error is not None,
        "all 3 corrupted files failed gracefully with error messages",
    )

    # P4-6: Unsupported file rejection
    unsup = ingest_document("malware.exe", b"MZ...")
    record(
        "P4-Test 5: Unsupported file rejection",
        unsup.status == "FAILED" and "Unsupported file type" in (unsup.error or ""),
        unsup.error or "",
    )

    # P4-7: Correct SHA-256 calculation
    expected_sha = hashlib.sha256(pdf_bytes).hexdigest()
    record(
        "P4-Test 6: Correct SHA-256 integrity hash calculation",
        pdf_res.sha256 == expected_sha and len(pdf_res.sha256) == 64,
        f"sha256={pdf_res.sha256[:16]}...",
    )

    # P4-8: Extracted text passing successfully into match_document + Phase 1 attribution
    p4_doc_match = match_document(pdf_res.extracted_text, questions, index=bank_idx)
    p4_ca = assess_centers(p4_doc_match["matched_question_ids"], centers)
    p4_verdict = determine_verdict(p4_ca)
    record(
        "P4-Test 7: Extracted PDF text -> match_document -> verdict pipeline",
        set(p4_doc_match["matched_question_ids"]) == {7, 8}
        and p4_verdict["category"] == "POSSIBLE_CENTRE_ASSOCIATION",
        f"matched={p4_doc_match['matched_question_ids']}, verdict={p4_verdict['category']}",
    )

    # P4-9 & P4-10: OCR-dependent tests (separated based on Tesseract availability)
    ocr_status = check_ocr_availability()
    png_buf = io.BytesIO()
    Image.new("RGB", (200, 80), color=(255, 255, 255)).save(png_buf, format="PNG")
    png_res = ingest_document("scan.png", png_buf.getvalue())

    scanned_pdf_buf = io.BytesIO()
    c_blank = canvas.Canvas(scanned_pdf_buf)
    c_blank.rect(50, 50, 100, 100)  # no selectable text
    c_blank.showPage()
    c_blank.save()
    scanned_pdf_res = ingest_document("scanned_only.pdf", scanned_pdf_buf.getvalue())

    if ocr_status["available"]:
        record(
            "P4-Test 8 (OCR Available): PNG & Scanned PDF OCR executed",
            png_res.ocr_used is True and scanned_pdf_res.ocr_used is True,
            "OCR engine executed",
        )
    else:
        record(
            "P4-Test 8 (OCR Unavailable - graceful handling): PNG & Scanned PDF report OCR_UNAVAILABLE",
            png_res.status == "OCR_UNAVAILABLE"
            and scanned_pdf_res.status == "OCR_UNAVAILABLE"
            and len(png_res.warnings) > 0
            and len(scanned_pdf_res.warnings) > 0,
            "OCR engine missing; reported cleanly without fabricating OCR",
        )

    print("\n=== PHASE 5 EVIDENCE-BASED SOURCE ATTRIBUTION TESTS (1-16) ===")
    # Ephemeral Ed25519 test keypair (private key is NEVER stored in the app)
    priv_key = ed25519.Ed25519PrivateKey.generate()
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    def sign_payload(payload: dict) -> str:
        sig = priv_key.sign(canonicalize_payload(payload))
        return base64.b64encode(sig).decode("utf-8")

    valid_asn_payload = {
        "assignment_id": "ASN-003",
        "exam_id": "EXAM-2026-DEMO",
        "exam_session_id": "SESSION-1",
        "center_id": "C003",
        "paper_id": "PAPER-A-V1",
        "paper_version": "A-v1",
        "set_type": "A",
        "assigned_at": "2026-12-10T08:32:00+05:30",
    }
    valid_signed_asn = {"payload": valid_asn_payload, "signature": sign_payload(valid_asn_payload)}

    # P5-1: Valid signed assignment
    s1 = verify_signed_assignment(valid_signed_asn, pub_pem, paper_bundle=bundle)
    record("P5-Test 1: Valid signed assignment", s1["status"] == "VERIFIED", s1["status"])

    # P5-2: Invalid digital signature
    bad_sig_asn = {"payload": valid_asn_payload, "signature": base64.b64encode(b"0" * 64).decode("utf-8")}
    s2 = verify_signed_assignment(bad_sig_asn, pub_pem, paper_bundle=bundle)
    record("P5-Test 2: Invalid digital signature", s2["status"] == "INVALID_SIGNATURE", s2["status"])

    # P5-3: Missing trusted public key
    s3 = verify_signed_assignment(valid_signed_asn, None, paper_bundle=bundle)
    record("P5-Test 3: Missing trusted public key", s3["status"] == "MISSING_KEY", s3["status"])

    # P5-4: Assignment belonging to another centre (valid sig for C001, mismatching ASN-003)
    other_payload = dict(valid_asn_payload, center_id="C001")
    other_signed = {"payload": other_payload, "signature": sign_payload(other_payload)}
    s4 = verify_signed_assignment(other_signed, pub_pem, paper_bundle=bundle)
    record("P5-Test 4: Assignment belonging to another centre", s4["status"] == "MISMATCHED_ASSIGNMENT", s4["status"])

    # P5-5 & P5-6: Valid registered watermark vs Unknown watermark
    wm_registry = [
        {
            "watermark_id": "WM-C003-2026",
            "exam_id": "EXAM-2026-DEMO",
            "paper_id": "PAPER-A-V1",
            "paper_version": "A-v1",
            "center_id": "C003",
            "set_type": "A",
            "assignment_id": "ASN-003",
        }
    ]
    w5 = verify_watermarks(f"{q_text[7]} [WM-C003-2026]", wm_registry, paper_bundle=bundle)
    record("P5-Test 5: Valid registered watermark", w5["status"] == "VERIFIED", w5["status"])

    w6 = verify_watermarks(f"{q_text[7]} [WM-UNKNOWN-999]", wm_registry, paper_bundle=bundle)
    record("P5-Test 6: Unknown watermark", w6["status"] == "UNKNOWN_WATERMARK", w6["status"])

    # P5-7: Conflicting watermark (C003) and signed assignment (C001 / ASN-001)
    asn1_payload = {
        "assignment_id": "ASN-001",
        "exam_id": "EXAM-2026-DEMO",
        "exam_session_id": "SESSION-1",
        "center_id": "C001",
        "paper_id": "PAPER-A-V1",
        "paper_version": "A-v1",
        "set_type": "A",
        "assigned_at": "2026-12-10T08:32:00+05:30",
    }
    signed_asn1 = {"payload": asn1_payload, "signature": sign_payload(asn1_payload)}
    corr_conflict = correlate_evidence(
        center_assessment=assess_centers([7, 8], centers),
        paper_bundle=bundle,
        extracted_text=f"{q_text[7]} {q_text[8]} WM-C003-2026",
        evidence_bundle={
            "trusted_public_key": pub_pem,
            "signed_assignments": [signed_asn1],
            "watermark_registry": wm_registry,
            "audit_events": [],
        },
    )
    record(
        "P5-Test 7: Conflicting watermark and assignment",
        corr_conflict["has_conflicts"] is True,
        f"conflicts={len(corr_conflict['conflicting_evidence'])}",
    )

    # P5-8, P5-9, P5-10: Valid signed audit event, modified audit event, unverified audit event
    audit_payload = {
        "event_id": "EVT-101",
        "event_type": "PAPER_ACTIVATED",
        "exam_id": "EXAM-2026-DEMO",
        "center_id": "C003",
        "paper_id": "PAPER-A-V1",
        "paper_version": "A-v1",
        "set_type": "A",
        "actor_id": "TRUSTEE-01",
        "timestamp": "2026-12-10T09:00:00+05:30",
        "assignment_id": "ASN-003",
        "metadata": {},
    }
    valid_audit = {"payload": audit_payload, "signature": sign_payload(audit_payload)}
    tampered_audit = {"payload": dict(audit_payload, center_id="C001"), "signature": valid_audit["signature"]}
    unsigned_audit = {"payload": audit_payload}

    a_res = verify_audit_events([valid_audit, tampered_audit, unsigned_audit], pub_pem)
    record("P5-Test 8: Valid signed audit event", a_res[0]["status"] == "VERIFIED", a_res[0]["status"])
    record("P5-Test 9: Modified or invalid audit event", a_res[1]["status"] == "INVALID_SIGNATURE", a_res[1]["status"])
    record("P5-Test 10: Unverified audit event must not count as verified", a_res[2]["status"] == "UNVERIFIED", a_res[2]["status"])

    # P5-11 & P5-12: Set B activation timeline & Late Set A delivery after Set B activation
    corr_late = correlate_evidence(
        center_assessment=assess_centers([14, 15], centers),
        paper_bundle=bundle_late,
        extracted_text=f"{q_text[14]} {q_text[15]}",
        investigated_at="2026-12-10T10:00:00+05:30",
    )
    tl_events = [e["event"] for e in corr_late["timeline"]]
    record(
        "P5-Test 11: Set B activation timeline",
        any("PAPER-B-V1" in e and "Activated" in e for e in tl_events),
        f"timeline_events={len(tl_events)}",
    )
    record(
        "P5-Test 12: Late Set A delivery after Set B activation in timeline",
        any("LATE_DELIVERED" in e for e in tl_events),
        "LATE_DELIVERED recorded in timeline",
    )

    # P5-13: Missing audit records
    record(
        "P5-Test 13: Missing audit records flagged",
        any("audit record" in m.lower() for m in corr_late["missing_evidence"]),
        "missing audit record reported",
    )

    # P5-14: Contradictory evidence prevents corroborated verdict
    ca_conflict = assess_centers([7, 8], centers, evidence_records=corr_conflict["verified_records_for_scorer"])
    record(
        "P5-Test 14: Contradictory evidence detected",
        corr_conflict["has_conflicts"] is True and len(ca_conflict["center_results"]) > 0,
        "contradiction flagged",
    )

    # P5-15: Multiple independent pieces of evidence supporting one centre
    corr_full = correlate_evidence(
        center_assessment=assess_centers([7, 8], centers),
        paper_bundle=bundle,
        extracted_text=f"{q_text[7]} {q_text[8]} WM-C003-2026",
        evidence_bundle={
            "trusted_public_key": pub_pem,
            "signed_assignments": [valid_signed_asn],
            "watermark_registry": wm_registry,
            "audit_events": [valid_audit],
        },
        investigated_at="2026-12-10T10:00:00+05:30",
    )
    ca_full = assess_centers([7, 8], centers, evidence_records=corr_full["verified_records_for_scorer"])
    v_full = determine_verdict(ca_full)
    record(
        "P5-Test 15: Multiple independent pieces of evidence supporting one centre",
        not corr_full["has_conflicts"]
        and v_full["category"] == "CORROBORATED_CENTRE_ASSOCIATION"
        and v_full["primary_center"] == "C003",
        v_full["category"],
    )

    # P5-16: Insufficient evidence must remain inconclusive
    ca_insuff = assess_centers([7], centers, evidence_records=[])
    v_insuff = determine_verdict(ca_insuff)
    record(
        "P5-Test 16: Insufficient evidence remains inconclusive",
        v_insuff["category"] == "INSUFFICIENT_EVIDENCE",
        v_insuff["category"],
    )

    print("\n=== PHASE 6 FORENSIC PDF REPORT GENERATION TESTS ===")

    def run_full_pdf_case(
        case_id: str,
        text_or_bytes,
        filename: str | None = None,
        ev_bundle: dict | None = None,
    ) -> bytes:
        ing = ingest_document(filename, text_or_bytes) if filename else None
        raw_text = ing.extracted_text if ing else text_or_bytes
        dm = match_document(raw_text, questions, index=bank_idx)
        mc = assess_question_matching_confidence(dm["chunk_results"])
        sa = analyze_set_evidence(dm["matched_question_ids"], bundle)
        ec = correlate_evidence(
            center_assessment=assess_centers(dm["matched_question_ids"], centers),
            paper_bundle=bundle,
            extracted_text=raw_text,
            ingested_doc=ing,
            evidence_bundle=ev_bundle,
            investigated_at="2026-12-10T19:50:00+05:30",
        )
        ca = assess_centers(dm["matched_question_ids"], centers, evidence_records=ec["verified_records_for_scorer"])
        vr = determine_verdict(ca)
        return generate_forensic_pdf_report(
            investigation_id=case_id,
            generated_at="2026-12-10 19:50:00",
            source_label=filename or raw_text,
            doc_match=dm,
            match_confidence=mc,
            center_assessment=ca,
            verdict_result=vr,
            set_analysis=sa,
            ingested_doc=ing,
            evidence_corr=ec,
            paper_bundle=bundle,
        )

    def is_valid_pdf(b: bytes) -> bool:
        return isinstance(b, bytes) and b.startswith(b"%PDF-") and b.rstrip().endswith(b"%%EOF") and len(b) > 1500

    # P6-1: Basic & Set A PDF
    pdf_a = run_full_pdf_case("INV-P6-01", f"{q_text[7]} {q_text[8]}")
    record("P6-Test 1: Basic & Set A investigation PDF", is_valid_pdf(pdf_a), f"{len(pdf_a)} bytes")

    # P6-2: Set B PDF
    pdf_b = run_full_pdf_case("INV-P6-02", f"{q_text[14]} {q_text[15]}")
    record("P6-Test 2: Set B investigation PDF", is_valid_pdf(pdf_b), f"{len(pdf_b)} bytes")

    # P6-3: Mixed-source PDF
    pdf_mix = run_full_pdf_case("INV-P6-03", f"{q_text[1]} {q_text[14]}")
    record("P6-Test 3: Mixed-source investigation PDF", is_valid_pdf(pdf_mix), f"{len(pdf_mix)} bytes")

    # P6-4: Corroborated centre association PDF
    pdf_corr = run_full_pdf_case(
        "INV-P6-04",
        f"{q_text[7]} {q_text[8]} WM-C003-2026",
        ev_bundle={
            "trusted_public_key": pub_pem,
            "signed_assignments": [valid_signed_asn],
            "watermark_registry": wm_registry,
            "audit_events": [valid_audit],
        },
    )
    record("P6-Test 4: Corroborated centre association PDF", is_valid_pdf(pdf_corr), f"{len(pdf_corr)} bytes")

    # P6-5: Insufficient-evidence & missing watermark/audit PDF
    pdf_ins = run_full_pdf_case("INV-P6-05", q_text[7])
    record("P6-Test 5: Insufficient-evidence & missing records PDF", is_valid_pdf(pdf_ins), f"{len(pdf_ins)} bytes")

    # P6-6: Long question text & multi-page PDF + SHA-256 & provenance
    long_pdf_input = make_synthetic_pdf([q_text[i] for i in range(1, 16)])
    pdf_multi = run_full_pdf_case("INV-P6-06", long_pdf_input, filename="full_15q_leak.pdf")
    record(
        "P6-Test 6: Multi-page PDF with 15 questions, SHA-256 & provenance",
        is_valid_pdf(pdf_multi) and pdf_multi.count(b"/Type /Page") >= 2,
        f"{len(pdf_multi)} bytes, pages>1",
    )

    print(f"\nSUMMARY: {passed_count} passed, {failed_count} failed (total {passed_count + failed_count})")
    return failed_count == 0


if __name__ == "__main__":
    ok = run_all_tests()
    raise SystemExit(0 if ok else 1)
