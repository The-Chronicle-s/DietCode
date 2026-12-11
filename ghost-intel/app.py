from dataclasses import asdict, is_dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
import streamlit as st

from dataset_state import DatasetState, resolve_dataset_state
from document_ingestion import SUPPORTED_EXTENSIONS, check_ocr_availability, ingest_document
from evidence_verification import correlate_evidence
from matcher import (
    DEFAULT_MATCHING_CONFIG,
    assess_question_matching_confidence,
    get_or_build_index,
    match_document,
    split_into_chunks,
)
from paper_integration import (
    analyze_set_evidence,
    validate_and_load_bundle,
)
from pdf_report import generate_forensic_pdf_report
from scorer import assess_centers
from universal_input import (
    MAX_UPLOAD_BYTES,
    adapt_centers_data,
    adapt_evidence_bundle,
    adapt_paper_integration_data,
    adapt_questions_data,
    inspect_uploaded_file,
    parse_csv_records,
    parse_xlsx_records,
)
from verdict import determine_verdict

BASE_DIR = Path(__file__).parent


def validate_questions(data) -> str | None:
    """Return an error message if questions JSON does not match the expected schema."""
    if not isinstance(data, list) or not data:
        return "Questions JSON must be a non-empty list of question objects."
    required_keys = {"id", "text", "keywords", "options"}
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            return f"Question at index {idx} must be a JSON object."
        missing = required_keys - set(item.keys())
        if missing:
            return f"Question at index {idx} is missing required fields: {', '.join(sorted(missing))}."
        if not isinstance(item["keywords"], list) or not isinstance(item["options"], list):
            return f"Question at index {idx} must have list values for 'keywords' and 'options'."
    return None


def validate_centers(data) -> str | None:
    """Return an error message if centers JSON does not match the expected schema."""
    if isinstance(data, dict):
        if not data:
            return "Centers JSON object must not be empty."
        for center_id, q_ids in data.items():
            if not isinstance(center_id, str) or not isinstance(q_ids, list):
                return f"Center '{center_id}' must map to a list of question IDs."
        return None

    if isinstance(data, list):
        if not data:
            return "Centers JSON list must not be empty."
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                return f"Center at index {idx} must be a JSON object."
            if "center_id" not in item or "question_ids" not in item:
                return f"Center at index {idx} must contain 'center_id' and 'question_ids'."
            if not isinstance(item["question_ids"], list):
                return f"Center at index {idx} must have a list for 'question_ids'."
        return None

    return "Centers JSON must be an object mapping center IDs to question ID lists, or a list of {center_id, question_ids} objects."


def validate_evidence_bundle(data) -> str | None:
    """Return an error message if evidence bundle JSON does not match the expected structure."""
    if not isinstance(data, dict):
        return "Evidence Bundle JSON must be a JSON object."
    if "trusted_public_key" in data and data["trusted_public_key"] is not None and not isinstance(data["trusted_public_key"], str):
        return "'trusted_public_key' must be a string or null."
    if "signed_assignments" in data and data["signed_assignments"] is not None and not isinstance(data["signed_assignments"], list):
        return "'signed_assignments' must be a list of signed assignment objects."
    if "audit_events" in data and data["audit_events"] is not None and not isinstance(data["audit_events"], list):
        return "'audit_events' must be a list of audit event objects."
    if "watermark_registry" in data and data["watermark_registry"] is not None and not isinstance(data["watermark_registry"], (list, dict)):
        return "'watermark_registry' must be a list or object."
    return None


def _dataset_sha256(uploaded_file, fallback_path: Path) -> str:
    """Compute short SHA-256 fingerprint of an uploaded file or fallback file."""
    if uploaded_file is not None:
        return hashlib.sha256(uploaded_file.getvalue()).hexdigest()[:16]
    if fallback_path.exists():
        return hashlib.sha256(fallback_path.read_bytes()).hexdigest()[:16]
    return "missing"


def _parse_dataset_or_fallback(uploaded_file, fallback_path: Path, label: str, allow_tabular: bool = False) -> tuple[object | None, str | None, str, int, object | None]:
    """Safely inspect and parse JSON (or CSV/XLSX when allowed) without exposing tracebacks."""
    if uploaded_file is not None:
        raw = uploaded_file.getvalue()
        safe_name = Path(uploaded_file.name).name
        insp = inspect_uploaded_file(safe_name, raw)
        if insp.errors:
            return None, insp.errors[0], safe_name, len(raw), insp
        ext = insp.extension
        try:
            if allow_tabular and (ext == ".csv" or insp.detected_type == "CSV"):
                return parse_csv_records(raw), None, safe_name, len(raw), insp
            if allow_tabular and (ext == ".xlsx" or insp.detected_type == "XLSX"):
                return parse_xlsx_records(raw), None, safe_name, len(raw), insp
            return json.loads(raw.decode("utf-8-sig")), None, safe_name, len(raw), insp
        except Exception as exc:
            return None, f"Invalid {label} ({safe_name}): {exc}", safe_name, len(raw), insp

    if not fallback_path.exists():
        return None, f"No {label} uploaded and default file '{fallback_path.name}' not found.", fallback_path.name, 0, None
    try:
        raw = fallback_path.read_bytes()
        return json.loads(raw.decode("utf-8-sig")), None, f"{fallback_path.name} (local reference)", len(raw), None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Failed to read default {label} ({fallback_path.name}): {exc}", fallback_path.name, 0, None


def _parse_json_or_fallback(uploaded_file, fallback_path: Path, label: str) -> tuple[object | None, str | None, str, int]:
    """Safely parse uploaded JSON or fallback without raising raw tracebacks."""
    data, err, name, size, _ = _parse_dataset_or_fallback(uploaded_file, fallback_path, label, allow_tabular=False)
    return data, err, name, size


def load_json_upload(uploaded_file, fallback_path: Path, label: str):
    """Parse an uploaded JSON file, or fall back to the local default file."""
    data, err, _, _ = _parse_json_or_fallback(uploaded_file, fallback_path, label)
    if err:
        st.error(err)
        st.stop()
    return data


def format_modification_details(word_diff: dict) -> str:
    """Format added/removed/replaced words into a concise string."""
    if not word_diff or not word_diff.get("has_changes"):
        return "None"
    parts = []
    if word_diff.get("added_words"):
        parts.append(f"Added: {', '.join(word_diff['added_words'])}")
    if word_diff.get("removed_words"):
        parts.append(f"Removed: {', '.join(word_diff['removed_words'])}")
    if word_diff.get("replaced_words"):
        reps = [f"{r['original']} -> {r['leaked']}" for r in word_diff["replaced_words"]]
        parts.append(f"Replaced: {', '.join(reps)}")
    return " | ".join(parts) if parts else "None"


def build_report(
    timestamp_str: str,
    source_label: str,
    doc_match: dict,
    match_confidence: dict,
    center_assessment: dict,
    verdict_result: dict,
    set_analysis: dict | None = None,
    ingested_doc=None,
    evidence_corr: dict | None = None,
) -> str:
    """Generate a structured plain-text forensic investigation report."""
    counts = doc_match["counts_by_type"]
    lines = [
        "=" * 72,
        "GHOST INTEL — EXAMINATION LEAK INVESTIGATION REPORT",
        "=" * 72,
        f"Timestamp          : {timestamp_str}",
        f"Source             : {source_label[:100]}{'...' if len(source_label) > 100 else ''}",
        f"Matching Mode      : {doc_match.get('match_mode', 'Matched via chunk breakdown')}",
        f"Semantic Backend   : {doc_match['semantic_backend']}",
        f"Match Confidence   : {match_confidence['level']} ({match_confidence['explanation']})",
    ]
    if ingested_doc is not None:
        lines.extend([
            "",
            "-" * 72,
            "0. DOCUMENT FORENSICS & EXTRACTION",
            "-" * 72,
            f"Filename           : {ingested_doc.filename}",
            f"File Type / Size   : {ingested_doc.file_type} ({ingested_doc.file_size_bytes} bytes)",
            f"Original SHA-256   : {ingested_doc.sha256}",
            f"Extraction Status  : {ingested_doc.status}",
            f"Extraction Method  : {ingested_doc.extraction_method}",
            f"Pages Processed    : {ingested_doc.page_count if ingested_doc.page_count is not None else 'N/A'}",
            f"OCR Used           : {ingested_doc.ocr_used}",
        ])
        if ingested_doc.warnings:
            lines.append(f"Extraction Warnings: {'; '.join(ingested_doc.warnings)}")
    lines.extend([
        "",
        "-" * 72,
        "1. QUESTION MATCHING OVERVIEW",
        "-" * 72,
        f"Total Extracted Chunks : {doc_match['total_chunks']}",
        f"Unique Matched Qs      : {doc_match['matched_count']}",
        f"Exact / Fuzzy / Mod    : {counts.get('EXACT', 0)} / {counts.get('FUZZY', 0)} / {counts.get('MODIFIED', 0)}",
        f"Semantic / Unmatched   : {counts.get('SEMANTIC', 0)} / {counts.get('UNMATCHED', 0)}",
        f"Duplicate Chunks       : {doc_match['duplicate_chunk_count']}",
        f"Ambiguous Chunks       : {len(doc_match['ambiguous_results'])}",
        f"Topics Matched         : {', '.join(doc_match['topics_matched']) if doc_match['topics_matched'] else 'None'}",
        "",
        "-" * 72,
        "2. QUESTION-LEVEL MATCHING DETAILS (BOUNDED SUMMARY)",
        "-" * 72,
    ])
    for idx, res in enumerate(doc_match["chunk_results"][:30], start=1):
        qid_str = str(res["matched_question_id"]) if res["matched_question_id"] is not None else "UNMATCHED"
        lines.append(
            f"Chunk {idx}: Type={res['match_type']} | Mode={res.get('match_mode', doc_match.get('match_mode', 'Matched via chunk breakdown'))} | ID={qid_str} | "
            f"Exact={res['exact_score']:.4f} | Fuzzy={res['fuzzy_score']:.4f} | "
            f"Semantic={res['semantic_score']:.4f} | Ambiguous={res['is_ambiguous']}"
        )
        lines.append(f"  Leaked  : {res['leaked_text'][:200]}")
        if res["original_text"]:
            lines.append(f"  Original: {res['original_text'][:200]}")
        mod_str = format_modification_details(res["word_diff"])
        if mod_str != "None":
            lines.append(f"  Changes : {mod_str}")
        lines.append(f"  Reason  : {res['explanation']}")
    if len(doc_match["chunk_results"]) > 30:
        lines.append(f"... ({len(doc_match['chunk_results']) - 30} additional chunks omitted; see JSON export)")

    lines.extend([
        "",
        "-" * 72,
        "3. CENTRE ASSOCIATION RESULTS (TOP 25)",
        "-" * 72,
    ])
    center_results = center_assessment.get("center_results", [])
    if center_assessment.get("total_matched_questions", 0) > 0 and center_results:
        lines.append(
            f"{'Centre':<8} | {'Assoc':<5} | {'Unique':<6} | {'Shared':<6} | {'% Match':<8} | Supporting Evidence"
        )
        lines.append("-" * 72)
        for row in center_results[:25]:
            ev_text = "; ".join(row["supporting_evidence"][:4]) if row["supporting_evidence"] else "None"
            lines.append(
                f"{row['center_id']:<8} | {row['associated_count']:<5} | "
                f"{row['unique_count']:<6} | {row['shared_count']:<6} | "
                f"{row['association_pct']:<7.1f}% | {ev_text}"
            )
        if len(center_results) > 25:
            lines.append(f"... ({len(center_results) - 25} additional centres omitted; see JSON export)")
    else:
        lines.append("No matched questions available for centre association.")

    competing = center_assessment.get("competing_candidates", [])
    missing = verdict_result.get("missing_evidence", [])
    lines.extend([
        "",
        f"Genuine Mixed-Source Unique Assignments: {center_assessment.get('genuine_mixed_sources', False)}",
        f"Competing Centre Count                 : {len(competing)}",
        f"Missing Independent Evidence           : {', '.join(missing) if missing else 'None'}",
    ])

    if set_analysis is not None:
        lines.extend([
            "",
            "-" * 72,
            "4. EXAMINATION PAPER OVERVIEW (SET A / SET B)",
            "-" * 72,
            f"Classification     : {set_analysis['classification']}",
            f"Summary            : {set_analysis['explanation']}",
            f"Synthetic Test Data: {set_analysis['synthetic_test_data']}",
            f"Paper Versions     : {', '.join(set_analysis['matched_paper_versions']) if set_analysis['matched_paper_versions'] else 'None'}",
        ])

    if evidence_corr is not None:
        lines.extend([
            "",
            "-" * 72,
            "5. EVIDENCE-BASED SOURCE ATTRIBUTION",
            "-" * 72,
            f"Watermark Status   : {evidence_corr['watermark_result']['status']} ({evidence_corr['watermark_result']['detail']})",
            f"Signed Assignments : {len(evidence_corr['signed_assignment_results'])} record(s) checked",
            f"Audit Events       : {len(evidence_corr['audit_results'])} event(s) checked",
            f"Supporting Evidence: {'; '.join(evidence_corr['supporting_evidence'][:10]) if evidence_corr['supporting_evidence'] else 'None'}",
            f"Conflicting        : {'; '.join(evidence_corr['conflicting_evidence'][:10]) if evidence_corr['conflicting_evidence'] else 'None'}",
            f"Missing Evidence   : {'; '.join(evidence_corr['missing_evidence']) if evidence_corr['missing_evidence'] else 'None'}",
        ])

    lines.extend([
        "",
        "-" * 72,
        "6. FINAL INVESTIGATION VERDICT",
        "-" * 72,
        f"Category: {verdict_result['category']}",
        f"Summary : {verdict_result['summary']}",
        "",
        "Note: Question similarity and paper assignments alone do not prove leak origin or individual responsibility.",
        "=" * 72,
    ])
    return "\n".join(lines)


def _inject_monochrome_css() -> None:
    """Inject a restrained, responsive black/charcoal/white monochrome design system."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #0A0A0B;
            color: #F4F4F5;
        }
        /* Preserve Streamlit toolbar while removing excessive top gap (~20-24px desktop) */
        [data-testid="stHeader"] {
            background-color: transparent;
            height: 2.25rem;
        }
        [data-testid="stAppViewBlockContainer"],
        [data-testid="stMainBlockContainer"],
        .main .block-container {
            padding-top: 1.35rem;
            padding-bottom: 2.25rem;
            padding-left: 1.5rem;
            padding-right: 1.5rem;
            max-width: 1440px;
            margin-left: auto;
            margin-right: auto;
        }
        .gi-shell-header {
            background-color: #121316;
            border: 1px solid #26282E;
            padding: 0.95rem 1.35rem;
            margin-bottom: 0.85rem;
        }
        .gi-title {
            font-size: 1.5rem;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: #FFFFFF;
            line-height: 1.2;
            margin: 0;
        }
        .gi-subtitle {
            font-size: 0.84rem;
            color: #9CA3AF;
            margin-top: 0.15rem;
        }
        .gi-meta-strip {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 0.65rem 1.4rem;
            margin-top: 0.65rem;
            padding-top: 0.55rem;
            border-top: 1px solid #26282E;
            font-size: 0.79rem;
            color: #D1D5DB;
        }
        .gi-meta-item {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            max-width: 100%;
            overflow-wrap: anywhere;
        }
        .gi-badge {
            display: inline-block;
            border: 1px solid #4B5563;
            background-color: #1A1C21;
            color: #F4F4F5;
            padding: 0.12rem 0.5rem;
            font-size: 0.72rem;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            font-weight: 600;
        }
        /* Navigation radio pills */
        div[data-testid="stRadio"] > div[role="radiogroup"] {
            gap: 0.45rem;
            flex-wrap: wrap;
        }
        div[data-testid="stRadio"] > div[role="radiogroup"] label {
            background-color: #121316;
            border: 1px solid #26282E;
            padding: 0.35rem 0.75rem;
            border-radius: 2px;
        }
        div[data-testid="stRadio"] > div[role="radiogroup"] label:hover {
            border-color: #6B7280;
        }
        /* Upload cards & metrics */
        [data-testid="stFileUploader"] {
            background-color: #121316;
            border: 1px solid #26282E;
            padding: 0.6rem 0.7rem;
            border-radius: 2px;
        }
        [data-testid="stFileUploaderFileName"] {
            max-width: 100%;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        [data-testid="stMetric"] {
            background-color: #121316;
            border: 1px solid #26282E;
            padding: 0.65rem 0.8rem;
            border-radius: 2px;
            font-variant-numeric: tabular-nums;
        }
        [data-testid="stMetricValue"] {
            font-variant-numeric: tabular-nums;
        }
        /* Buttons */
        .stButton > button,
        .stDownloadButton > button {
            min-height: 2.4rem;
            padding: 0.45rem 1.05rem;
            border-radius: 2px;
            font-weight: 600;
            border: 1px solid #3F434D;
        }
        .stButton > button:hover,
        .stDownloadButton > button:hover {
            border-color: #E5E7EB;
        }
        .gi-step-bar {
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 0.5rem;
            margin: 0.65rem 0 1rem 0;
        }
        .gi-step {
            background-color: #121316;
            border: 1px solid #26282E;
            padding: 0.55rem 0.7rem;
            font-size: 0.76rem;
        }
        .gi-step-done {
            border-color: #9CA3AF;
            background-color: #181A1F;
        }
        .gi-step-active {
            border-color: #FFFFFF;
            background-color: #1E2026;
        }
        .gi-step-fail {
            border-color: #EF4444;
        }
        .gi-step-num {
            color: #9CA3AF;
            font-size: 0.68rem;
            letter-spacing: 0.06em;
            text-transform: uppercase;
        }
        .gi-step-title {
            color: #F4F4F5;
            font-weight: 600;
            margin-top: 0.15rem;
        }
        .gi-panel {
            background-color: #121316;
            border: 1px solid #26282E;
            padding: 0.9rem 1.15rem;
            margin-bottom: 0.85rem;
        }
        .gi-verdict-box {
            background-color: #141519;
            border: 1px solid #3F434D;
            border-left: 4px solid #F4F4F5;
            color: #F4F4F5;
            padding: 1rem 1.25rem;
            margin: 0.75rem 0;
        }
        .gi-mono {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 0.82rem;
            color: #E5E7EB;
        }
        @media (max-width: 1024px) {
            [data-testid="stAppViewBlockContainer"],
            [data-testid="stMainBlockContainer"],
            .main .block-container {
                padding-top: 1.1rem;
                padding-left: 1rem;
                padding-right: 1rem;
            }
            [data-testid="stHorizontalBlock"] {
                flex-wrap: wrap;
                gap: 0.65rem;
            }
            [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
                min-width: calc(50% - 0.5rem);
            }
        }
        @media (max-width: 640px) {
            [data-testid="stAppViewBlockContainer"],
            [data-testid="stMainBlockContainer"],
            .main .block-container {
                padding-top: 0.85rem;
                padding-left: 0.75rem;
                padding-right: 0.75rem;
            }
            [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
                min-width: 100%;
            }
            .gi-step-bar {
                grid-template-columns: 1fr;
            }
        }
        button:focus-visible, input:focus-visible, textarea:focus-visible {
            outline: 2px solid #F4F4F5 !important;
            outline-offset: 2px !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_results_view(res: dict) -> None:
    """Render the structured 6-section investigator results and exports."""
    doc_match = res["doc_match"]
    match_confidence = res["match_confidence"]
    center_assessment = res["center_assessment"]
    verdict_result = res["verdict_result"]
    set_analysis = res.get("set_analysis")
    evidence_corr = res.get("evidence_corr")
    ingested_res = res.get("ingested_doc")
    ds_sum = res.get("dataset_summary") or {}
    counts = doc_match["counts_by_type"]

    # SECTION A — Investigation Summary
    st.subheader("SECTION A — Investigation Summary")
    s1, s2, s3, s4 = st.columns(4)
    s1.metric("Investigation ID", res.get("investigation_id", "N/A"))
    s2.metric("Exam / Session", f"{', '.join(ds_sum.get('exam_ids') or ['N/A'])} / {', '.join(ds_sum.get('session_ids') or ['N/A'])}")
    s3.metric("Source Document", ingested_res.filename if ingested_res else "Direct Text")
    s4.metric("Extraction Status", ingested_res.status if ingested_res else "DIRECT_INPUT")

    if ingested_res is not None:
        st.markdown(
            f'<div class="gi-panel"><span class="gi-badge">Integrity Fingerprint</span> '
            f'<span class="gi-mono">SHA-256: {ingested_res.sha256}</span><br/>'
            f'<span style="color:#9CA3AF;font-size:0.82rem;">'
            f'Method: {ingested_res.extraction_method} | Pages: {ingested_res.page_count if ingested_res.page_count is not None else "N/A"} | '
            f'OCR Used: {"Yes" if ingested_res.ocr_used else "No"}'
            f'</span></div>',
            unsafe_allow_html=True,
        )

    # SECTION B — Question Findings
    st.subheader("SECTION B — Question Findings")
    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Candidates", doc_match["total_chunks"])
    m2.metric("Exact", counts.get("EXACT", 0))
    m3.metric("Fuzzy", counts.get("FUZZY", 0))
    m4.metric("Modified", counts.get("MODIFIED", 0))
    m5.metric("Semantic", counts.get("SEMANTIC", 0))
    m6.metric("Unmatched", counts.get("UNMATCHED", 0))

    st.caption(
        f"Matching Mode: {doc_match.get('match_mode', 'Matched via chunk breakdown')} | "
        f"Matching Confidence: {match_confidence['level']} — {match_confidence['explanation']} "
        f"| Duplicates deduplicated: {doc_match['duplicate_chunk_count']} | Ambiguous: {len(doc_match['ambiguous_results'])}"
    )

    chunk_results = doc_match.get("chunk_results", [])
    if chunk_results:
        display_chunks = chunk_results[:50]
        match_rows = [
            {
                "Leaked Excerpt": r["leaked_text"][:220],
                "Question ID": r["matched_question_id"] if r["matched_question_id"] is not None else "UNMATCHED",
                "Original Question": r["original_text"][:220] if r["original_text"] else "—",
                "Classification": r["match_type"],
                "Mode": r.get("match_mode", doc_match.get("match_mode", "Matched via chunk breakdown")),
                "Scores": f"E={r['exact_score']:.2f} F={r['fuzzy_score']:.2f} S={r['semantic_score']:.2f}",
                "Modifications": format_modification_details(r["word_diff"]),
            }
            for r in display_chunks
        ]
        st.table(match_rows)
        if len(chunk_results) > 50:
            st.caption(f"Showing first 50 of {len(chunk_results)} chunks. Download Evidence JSON for all items.")

    if doc_match["ambiguous_results"]:
        with st.expander(f"Ambiguous Matches ({len(doc_match['ambiguous_results'])})"):
            for amb in doc_match["ambiguous_results"][:25]:
                cand_str = "; ".join(f"ID {c['question_id']} ({c['score']:.4f})" for c in amb["alternative_candidates"])
                st.write(f"- **{amb['leaked_text'][:160]}** — {amb['ambiguity_reason']} [{cand_str}]")

    # SECTION C — Paper Identification
    st.subheader("SECTION C — Paper Identification (Set A / Set B)")
    if set_analysis is not None:
        st.write(f"**Set Classification:** `{set_analysis['classification']}` — {set_analysis['explanation']}")
        if set_analysis.get("set_b_context_note"):
            st.info(set_analysis["set_b_context_note"])
        if set_analysis["question_paper_mappings"]:
            with st.expander(f"Question-to-Paper Mapping Details ({len(set_analysis['question_paper_mappings'])} questions)"):
                st.table(
                    [
                        {
                            "Question ID": m["question_id"],
                            "Set Presence": m["set_scope"],
                            "Paper Versions": ", ".join(m["paper_versions"][:6]) or "None",
                            "Assigned Centres": len(m["assigned_centers"]),
                            "Activated Centres": len(m["activated_centers"]),
                            "Set Ambiguity": "Yes" if m["is_set_ambiguous"] else "No",
                        }
                        for m in set_analysis["question_paper_mappings"][:50]
                    ]
                )
    else:
        st.write("Paper integration records not supplied for this investigation.")

    # SECTION D — Centre Association
    st.subheader("SECTION D — Centre Association")
    if center_assessment["total_matched_questions"] > 0:
        all_center_rows = center_assessment["center_results"]
        display_limit = 25
        center_rows = [
            {
                "Centre ID": row["center_id"],
                "Matched": f"{row['associated_count']}/{center_assessment['total_matched_questions']}",
                "Unique": row["unique_count"],
                "Shared": row["shared_count"],
                "Overlap (%)": f"{row['association_pct']:.1f}%",
                "Independent Evidence": (
                    "; ".join(row["supporting_evidence"][:4])
                    + (f" (+{len(row['supporting_evidence']) - 4} more)" if len(row["supporting_evidence"]) > 4 else "")
                ) if row["supporting_evidence"] else "None",
                "Competing": (
                    ", ".join(row["competing_centers"][:6])
                    + (f" (+{len(row['competing_centers']) - 6} more)" if len(row["competing_centers"]) > 6 else "")
                ) if row["competing_centers"] else "None",
            }
            for row in all_center_rows[:display_limit]
        ]
        st.caption(
            f"Showing top {min(display_limit, len(all_center_rows))} of {len(all_center_rows)} evaluated centres "
            f"({len(center_assessment.get('competing_candidates', []))} competing). "
            "Shared question overlap alone does not identify a unique leak source."
        )
        st.table(center_rows)
    else:
        st.write("No matched questions available for centre association.")

    # SECTION E — Evidence and Timeline
    st.subheader("SECTION E — Evidence and Timeline")
    if evidence_corr is not None:
        wm = evidence_corr["watermark_result"]
        e1, e2, e3 = st.columns(3)
        e1.metric("Watermark Status", wm["status"])
        e2.metric("Signed Assignments", len(evidence_corr["signed_assignment_results"]))
        e3.metric("Audit Events", len(evidence_corr["audit_results"]))
        st.write(f"**Watermark Detail:** {wm['detail']}")
        if wm.get("quality_note"):
            st.warning(wm["quality_note"])

        if evidence_corr["signed_assignment_results"]:
            with st.expander(f"Signed Assignment Verification ({len(evidence_corr['signed_assignment_results'])})"):
                st.table(
                    [
                        {
                            "Assignment ID": sr.get("assignment_id"),
                            "Centre ID": sr.get("center_id"),
                            "Status": sr["status"],
                            "Detail": sr["detail"],
                        }
                        for sr in evidence_corr["signed_assignment_results"][:50]
                    ]
                )
        if evidence_corr["audit_results"]:
            with st.expander(f"Audit Event Verification ({len(evidence_corr['audit_results'])})"):
                st.table(
                    [
                        {
                            "Event ID": ev.get("event_id"),
                            "Type": ev.get("event_type"),
                            "Centre": ev.get("center_id") or "System",
                            "Timestamp": ev.get("timestamp") or "Missing",
                            "Status": ev["status"],
                        }
                        for ev in evidence_corr["audit_results"][:50]
                    ]
                )
        if evidence_corr["timeline"]:
            with st.expander(f"Chronological Evidence Timeline ({len(evidence_corr['timeline'])} events)"):
                st.table(
                    [
                        {
                            "Timestamp": t.get("timestamp") or "Missing",
                            "Event": t["event"],
                            "Centre": t["center_id"],
                            "Source": t["source"],
                            "Status": t["verification_status"],
                        }
                        for t in evidence_corr["timeline"][:50]
                    ]
                )

    # SECTION F — Conclusion
    st.subheader("SECTION F — Conclusion")
    st.markdown(
        f"""
        <div class="gi-verdict-box">
            <div style="font-size:0.75rem;letter-spacing:0.08em;color:#9CA3AF;text-transform:uppercase;">Final Verdict</div>
            <div style="font-size:1.15rem;font-weight:700;margin:0.2rem 0 0.4rem 0;">{verdict_result['category']}</div>
            <div style="font-size:0.95rem;">{verdict_result['summary']}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c_facts, c_missing = st.columns(2)
    with c_facts:
        st.write("**Verified Facts & Supporting Evidence**")
        if evidence_corr and evidence_corr["supporting_evidence"]:
            for item in evidence_corr["supporting_evidence"][:12]:
                st.write(f"- {item}")
        else:
            st.write("- No independently verified cryptographic or watermark evidence established.")
        if evidence_corr and evidence_corr["conflicting_evidence"]:
            st.write("**Conflicting Evidence**")
            for item in evidence_corr["conflicting_evidence"][:10]:
                st.write(f"- {item}")
    with c_missing:
        st.write("**Possible Explanations & Limitations**")
        if center_assessment.get("competing_candidates"):
            st.write(f"- Competing centres ({len(center_assessment['competing_candidates'])}): {', '.join(center_assessment['competing_candidates'][:10])}")
        st.write("- Text similarity and paper assignments alone cannot prove individual responsibility.")
        st.write("**Missing Information**")
        if verdict_result.get("missing_evidence"):
            for item in verdict_result["missing_evidence"]:
                st.write(f"- {item}")
        else:
            st.write("- None flagged.")


def build_structured_evidence_json(res: dict) -> str:
    """Serialize complete un-truncated forensic investigation data to JSON."""
    pb = res.get("paper_bundle")
    ing = res.get("ingested_doc")
    return json.dumps(
        {
            "investigation_id": res.get("investigation_id"),
            "dataset_summary": res.get("dataset_summary"),
            "source_document": {
                "filename": ing.filename,
                "file_type": ing.file_type,
                "file_size_bytes": ing.file_size_bytes,
                "sha256": ing.sha256,
                "status": ing.status,
                "extraction_method": ing.extraction_method,
                "page_count": ing.page_count,
                "ocr_used": ing.ocr_used,
                "segments": ing.segments,
                "warnings": ing.warnings,
            } if ing is not None else None,
            "doc_match": res["doc_match"],
            "match_confidence": res["match_confidence"],
            "center_assessment": res["center_assessment"],
            "set_analysis": res.get("set_analysis"),
            "paper_bundle": asdict(pb) if (pb is not None and is_dataclass(pb)) else pb,
            "evidence_corr": res.get("evidence_corr"),
            "verdict_result": res["verdict_result"],
        },
        indent=2,
        default=str,
    )


def _render_downloads(res: dict) -> None:
    """Render report download buttons for PDF, TXT, and structured Evidence JSON."""
    col_dl_pdf, col_dl_txt, col_dl_json = st.columns(3)
    with col_dl_pdf:
        st.download_button(
            label="Download Forensic Report",
            data=res["pdf_bytes"],
            file_name=res["pdf_filename"],
            mime="application/pdf",
            type="primary",
        )
    with col_dl_txt:
        st.download_button(
            label="Download Text Report",
            data=res["report_text"],
            file_name=res["report_filename"],
            mime="text/plain",
        )
    with col_dl_json:
        structured_export = build_structured_evidence_json(res)
        st.download_button(
            label="Download Evidence JSON",
            data=structured_export,
            file_name=f"evidence_export_{res.get('investigation_id', 'report')}.json",
            mime="application/json",
        )


def main() -> None:
    st.set_page_config(
        page_title="GHOST INTEL — Examination Leak Investigation System",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    _inject_monochrome_css()

    st.session_state.setdefault("uploader_nonce", 0)
    st.session_state.setdefault("use_local_demo", False)

    header_slot = st.empty()

    nav_section = st.radio(
        "Navigation",
        options=[
            "New Investigation",
            "Investigation Results",
            "Evidence and Reports",
            "Dataset Management",
            "System Information",
        ],
        horizontal=True,
        label_visibility="collapsed",
    )

    def _render_header(summary: dict | None, res: dict | None) -> None:
        inv_id = res.get("investigation_id") if res else "NONE"
        if not summary or summary.get("source_mode") == "EMPTY":
            app_status = "NO DATASET"
            exam_badge = "UNBOUND"
            sess_badge = "UNBOUND"
        else:
            base_status = summary.get("header_status", "READY")
            app_status = f"{base_status} · INVESTIGATION LOADED" if res else base_status
            exam_badge = ", ".join(summary.get("exam_ids") or []) or "UNBOUND"
            sess_badge = ", ".join(summary.get("session_ids") or []) or "UNBOUND"
        header_slot.markdown(
            f"""
            <div class="gi-shell-header">
                <div class="gi-title">GHOST INTEL</div>
                <div class="gi-subtitle">Examination Leak Investigation System</div>
                <div class="gi-meta-strip">
                    <span class="gi-meta-item"><span class="gi-badge">{app_status}</span></span>
                    <span class="gi-meta-item">Investigation ID: <span class="gi-mono">{inv_id}</span></span>
                    <span class="gi-meta-item">Exam ID: <span class="gi-mono">{exam_badge}</span></span>
                    <span class="gi-meta-item">Session ID: <span class="gi-mono">{sess_badge}</span></span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    last_res = st.session_state.get("last_result")

    if nav_section == "New Investigation":
        # STEP 01 — Reference Dataset (Area A)
        st.subheader("STEP 01 — Reference Dataset")
        st.caption("Upload reference examination files (JSON/CSV/XLSX) or explicitly select the local demonstration dataset.")

        use_local_demo = st.checkbox(
            "USE LOCAL DEMONSTRATION DATASET",
            key="use_local_demo",
            help="Deliberately load local workspace demo files (questions.json, centers.json, synthetic_paper_records.json). Never loaded automatically.",
        )

        nonce = st.session_state["uploader_nonce"]
        col_q, col_c, col_p, col_e = st.columns(4)
        with col_q:
            uploaded_questions = st.file_uploader("Questions Data (JSON/CSV/XLSX)", type=["json", "csv", "xlsx"], key=f"up_q_{nonce}")
        with col_c:
            uploaded_centers = st.file_uploader("Examination Centres (JSON/CSV/XLSX)", type=["json", "csv", "xlsx"], key=f"up_c_{nonce}")
        with col_p:
            uploaded_papers = st.file_uploader("Paper Integration (JSON)", type=["json"], key=f"up_p_{nonce}")
        with col_e:
            uploaded_evidence = st.file_uploader("Evidence Bundle (JSON)", type=["json"], key=f"up_e_{nonce}")

        confirm_medium = st.session_state.get("confirm_medium_mappings", False)
        ds_state = resolve_dataset_state(
            uploaded_questions=uploaded_questions,
            uploaded_centers=uploaded_centers,
            uploaded_papers=uploaded_papers,
            uploaded_evidence=uploaded_evidence,
            base_dir=BASE_DIR,
            use_local_demo=use_local_demo,
            confirm_medium=confirm_medium,
            validate_questions_fn=validate_questions,
            validate_centers_fn=validate_centers,
            validate_evidence_fn=validate_evidence_bundle,
        )

        # Invalidate stale investigation results whenever the active dataset changes
        if last_res is not None:
            prev_fp = (last_res.get("dataset_summary") or {}).get("dataset_fingerprint")
            if prev_fp != ds_state.dataset_fingerprint:
                st.session_state.pop("last_result", None)
                last_res = None

        dataset_summary = ds_state.to_summary_dict()
        st.session_state["active_dataset_summary"] = dataset_summary
        _render_header(dataset_summary, last_res)

        questions = ds_state.questions
        centers = ds_state.centers
        paper_bundle = ds_state.paper_bundle
        evidence_bundle = ds_state.evidence_bundle
        validation_errors = ds_state.validation_errors
        adaptation_warnings = ds_state.warnings
        mapping_preview_rows = ds_state.mapping_preview_rows
        ambiguous_prompts = ds_state.ambiguous_prompts
        exam_ids = ds_state.exam_ids
        session_ids = ds_state.session_ids
        readiness = ds_state.readiness

        if ambiguous_prompts:
            st.warning(
                "Ambiguous field mappings detected (Medium confidence): "
                + "; ".join(f"{a['field']} -> {a['suggested']}" for a in ambiguous_prompts)
            )
            st.checkbox(
                "Confirm suggested medium-confidence field mappings",
                key="confirm_medium_mappings",
            )

        d1, d2, d3, d4, d5, d6 = st.columns(6)
        d1.metric("Questions", ds_state.questions_count)
        d2.metric("Centres", ds_state.centers_count)
        d3.metric("Papers", ds_state.paper_versions)
        d4.metric("Assignments", ds_state.assignments_count)
        d5.metric("Activations", ds_state.activations_count)
        d6.metric("Evidence Items", ds_state.evidence_records_count)

        if validation_errors:
            for err in validation_errors:
                st.error(err)
        elif ds_state.source_mode == "EMPTY":
            st.info("Awaiting reference dataset — upload Questions and Centres files above, or enable USE LOCAL DEMONSTRATION DATASET.")
        else:
            src_tag = "DEMO DATA" if ds_state.source_mode == "LOCAL_DEMO_DEFAULT" else "USER UPLOADED"
            st.caption(
                f"Source: {src_tag} | Readiness: {readiness} | Exam ID: {', '.join(exam_ids) or 'UNBOUND'} | "
                f"Session ID: {', '.join(session_ids) or 'UNBOUND'} | Files Loaded: {ds_state.files_loaded}/4"
            )
        if ds_state.capability_notes:
            for note in ds_state.capability_notes:
                st.caption(f"Note: {note}")
        with st.expander("Technical Dataset Details & File Fingerprints"):
            st.write(f"- **Questions:** `{ds_state.file_sources.get('questions')}` ({ds_state.file_sizes.get('questions', 0)} bytes, SHA-256 `{ds_state.questions_sha256}`)")
            st.write(f"- **Centres:** `{ds_state.file_sources.get('centers')}` ({ds_state.file_sizes.get('centers', 0)} bytes, SHA-256 `{ds_state.centers_sha256}`)")
            st.write(f"- **Paper Integration:** `{ds_state.file_sources.get('papers')}` ({ds_state.file_sizes.get('papers', 0)} bytes, SHA-256 `{ds_state.papers_sha256}`)")
            st.write(f"- **Evidence Bundle:** `{ds_state.file_sources.get('evidence')}` ({ds_state.file_sizes.get('evidence', 0)} bytes, SHA-256 `{ds_state.evidence_sha256}`)")
        if adaptation_warnings:
            with st.expander(f"Normalization & Compatibility Warnings ({len(adaptation_warnings)})"):
                for w in adaptation_warnings[:25]:
                    st.write(f"- {w}")
        if mapping_preview_rows:
            with st.expander(f"Schema Adaptation & Field Mapping Preview ({len(mapping_preview_rows)} mappings)"):
                st.table(mapping_preview_rows[:40])

        # STEP 02 — Suspected Leak Document (Area B)
        st.divider()
        st.subheader("STEP 02 — Suspected Leak Document")
        input_mode = st.radio(
            "Document Input Mode",
            options=["Upload file", "Paste text"],
            horizontal=True,
        )

        leaked_text = ""
        source_label = ""
        ingested_doc = None
        if input_mode == "Paste text":
            leaked_text = st.text_area(
                "Leaked Examination Text",
                height=140,
                placeholder="Paste suspicious examination text here...",
            )
            source_label = leaked_text.strip()
        else:
            uploaded_paper = st.file_uploader(
                "Upload Suspected Document (PDF, DOCX, PNG, JPG, JPEG, TXT)",
                type=["pdf", "docx", "png", "jpg", "jpeg", "txt"],
                key="up_leak_doc",
            )
            if uploaded_paper is not None:
                raw_bytes = uploaded_paper.getvalue()
                ingested_doc = ingest_document(uploaded_paper.name, raw_bytes)
                source_label = f"Uploaded file: {ingested_doc.filename} (SHA-256: {ingested_doc.sha256})"
                f1, f2, f3, f4, f5 = st.columns(5)
                f1.metric("Filename", ingested_doc.filename)
                f2.metric("Type", ingested_doc.file_type)
                f3.metric("Size (bytes)", ingested_doc.file_size_bytes)
                f4.metric("Pages", ingested_doc.page_count if ingested_doc.page_count is not None else "N/A")
                f5.metric("Status", ingested_doc.status)
                st.markdown(f'<span class="gi-mono">SHA-256: {ingested_doc.sha256}</span>', unsafe_allow_html=True)
                if ingested_doc.error:
                    st.error(f"Document extraction error: {ingested_doc.error}")
                elif ingested_doc.status == "OCR_UNAVAILABLE":
                    st.error(
                        "Scanned content detected, but OCR is unavailable on this host. "
                        "Text extraction could not be completed and no OCR text was fabricated."
                    )
                leaked_text = ingested_doc.extracted_text

        # STEP 03 — Extraction Review
        st.divider()
        st.subheader("STEP 03 — Extraction Review")
        extracted_candidates = split_into_chunks(leaked_text, config=DEFAULT_MATCHING_CONFIG) if leaked_text.strip() else []
        excluded_indices: set[int] = set()
        if leaked_text.strip():
            r1, r2, r3 = st.columns(3)
            r1.metric("Question Candidates", len(extracted_candidates))
            r2.metric("Segments / Pages", len(ingested_doc.segments) if ingested_doc else 1)
            r3.metric("OCR Status", "Used" if (ingested_doc and ingested_doc.ocr_used) else ("Available" if check_ocr_availability()["available"] else "Unavailable"))
            if ingested_doc and ingested_doc.warnings:
                for w in ingested_doc.warnings:
                    st.warning(str(w))
            if extracted_candidates:
                with st.expander(f"Preview Extracted Question Candidates ({len(extracted_candidates)})"):
                    for idx, cand in enumerate(extracted_candidates[:25]):
                        keep = st.checkbox(f"Q-Candidate {idx + 1}: {cand[:140]}", value=True, key=f"keep_cand_{idx}")
                        if not keep:
                            excluded_indices.add(idx)
                    if len(extracted_candidates) > 25:
                        st.caption(f"Showing first 25 of {len(extracted_candidates)} candidates.")
        else:
            st.caption("Upload or paste a suspicious document in STEP 02 to review extracted question candidates.")

        # STEP 04 — Investigation
        st.divider()
        st.subheader("STEP 04 — Investigation")
        step_states = [
            ("STEP 01", "Reference Dataset", "INVALID" if validation_errors else "DONE"),
            ("STEP 02", "Suspected Document", "DONE" if (leaked_text.strip() and not (ingested_doc and ingested_doc.error)) else "PENDING"),
            ("STEP 03", "Extraction Review", "DONE" if extracted_candidates else "PENDING"),
            ("STEP 04", "Investigation", "DONE" if last_res else "ACTIVE"),
            ("STEP 05", "Results & Report", "DONE" if last_res else "PENDING"),
        ]
        step_html = '<div class="gi-step-bar">' + "".join(
            f'<div class="gi-step {"gi-step-fail" if st_val == "INVALID" else ("gi-step-done" if st_val == "DONE" else ("gi-step-active" if st_val == "ACTIVE" else ""))}">'
            f'<div class="gi-step-num">{num} · {st_val}</div>'
            f'<div class="gi-step-title">{title}</div></div>'
            for num, title, st_val in step_states
        ) + "</div>"
        st.markdown(step_html, unsafe_allow_html=True)

        def _reset_investigation():
            st.session_state.pop("last_result", None)
            st.session_state.pop("active_dataset_summary", None)
            st.session_state["use_local_demo"] = False
            st.session_state["confirm_medium_mappings"] = False
            st.session_state["uploader_nonce"] = st.session_state.get("uploader_nonce", 0) + 1

        col_run, col_reset = st.columns([2, 1])
        run_clicked = col_run.button("Start Investigation", type="primary", disabled=not ds_state.can_investigate)
        col_reset.button("Start New Investigation", on_click=_reset_investigation)

        if run_clicked:
            st.session_state.pop("last_result", None)
            if validation_errors:
                st.error("Resolve reference dataset validation errors in STEP 01 before running the investigation.")
                st.stop()
            if input_mode == "Upload file" and ingested_doc is None:
                st.warning("Upload a suspicious examination document in STEP 02 before starting.")
                st.stop()
            if ingested_doc is not None and ingested_doc.error:
                st.error(f"Cannot investigate failed document: {ingested_doc.error}")
                st.stop()
            if not leaked_text.strip():
                st.warning("No extractable question text available for investigation.")
                st.stop()

            filtered_text = (
                "\n".join(c for i, c in enumerate(extracted_candidates) if i not in excluded_indices)
                if excluded_indices
                else leaked_text
            )
            if not filtered_text.strip():
                st.warning("All extracted candidates were excluded. Keep at least one candidate to investigate.")
                st.stop()

            with st.status("Running forensic investigation...", expanded=True) as status_box:
                st.write("Validating reference records and dataset identity...")
                known_qids = {q["id"] for q in questions}
                st.write("Building question index...")
                bank_index = get_or_build_index(questions, config=DEFAULT_MATCHING_CONFIG)
                st.write("Matching question candidates...")
                doc_match = match_document(
                    filtered_text,
                    questions,
                    index=bank_index,
                    config=DEFAULT_MATCHING_CONFIG,
                )
                if doc_match["total_chunks"] == 0:
                    status_box.update(label="Investigation stopped: no usable question chunks.", state="error")
                    st.warning("Input is too short to extract any question chunks.")
                    st.stop()

                now = datetime.now()
                timestamp_str = now.strftime("%Y-%m-%d %H:%M:%S")
                investigated_iso = now.isoformat(timespec="seconds")
                investigation_id = f"INV-{now.strftime('%Y%m%d-%H%M%S')}"

                st.write("Evaluating question matching confidence & centre overlap...")
                match_confidence = assess_question_matching_confidence(
                    doc_match["chunk_results"],
                    config=DEFAULT_MATCHING_CONFIG,
                )
                initial_assessment = assess_centers(doc_match["matched_question_ids"], centers)

                st.write("Verifying cryptographic evidence & watermarks...")
                evidence_corr = correlate_evidence(
                    center_assessment=initial_assessment,
                    paper_bundle=paper_bundle,
                    extracted_text=leaked_text,
                    ingested_doc=ingested_doc,
                    evidence_bundle=evidence_bundle,
                    investigated_at=investigated_iso,
                )
                st.write("Correlating Set A / Set B paper versions & centre associations...")
                center_assessment = assess_centers(
                    doc_match["matched_question_ids"],
                    centers,
                    evidence_records=evidence_corr["verified_records_for_scorer"],
                )
                verdict_result = determine_verdict(center_assessment)
                if evidence_corr["has_conflicts"] and verdict_result["category"] == "CORROBORATED_CENTRE_ASSOCIATION":
                    verdict_result = {
                        "category": "CONTENT_ASSOCIATION_FOUND",
                        "summary": (
                            "Conflicting independent evidence detected; cannot corroborate a single centre "
                            "until contradictions are resolved."
                        ),
                        "primary_center": None,
                        "competing_candidates": verdict_result["competing_candidates"],
                        "missing_evidence": evidence_corr["missing_evidence"],
                    }
                set_analysis = (
                    analyze_set_evidence(doc_match["matched_question_ids"], paper_bundle)
                    if paper_bundle is not None
                    else None
                )
                st.write("Preparing concise forensic PDF report & evidence export...")
                report_text = build_report(
                    timestamp_str=timestamp_str,
                    source_label=source_label,
                    doc_match=doc_match,
                    match_confidence=match_confidence,
                    center_assessment=center_assessment,
                    verdict_result=verdict_result,
                    set_analysis=set_analysis,
                    ingested_doc=ingested_doc,
                    evidence_corr=evidence_corr,
                )
                pdf_bytes = generate_forensic_pdf_report(
                    investigation_id=investigation_id,
                    generated_at=timestamp_str,
                    source_label=source_label,
                    doc_match=doc_match,
                    match_confidence=match_confidence,
                    center_assessment=center_assessment,
                    verdict_result=verdict_result,
                    set_analysis=set_analysis,
                    ingested_doc=ingested_doc,
                    evidence_corr=evidence_corr,
                    paper_bundle=paper_bundle,
                )
                status_box.update(label=f"Investigation {investigation_id} complete.", state="complete")

            st.session_state["last_result"] = {
                "investigation_id": investigation_id,
                "dataset_summary": dataset_summary,
                "doc_match": doc_match,
                "match_confidence": match_confidence,
                "center_assessment": center_assessment,
                "verdict_result": verdict_result,
                "set_analysis": set_analysis,
                "paper_bundle": paper_bundle,
                "ingested_doc": ingested_doc,
                "evidence_corr": evidence_corr,
                "report_text": report_text,
                "report_filename": f"leak_report_{now.strftime('%Y%m%d_%H%M%S')}.txt",
                "pdf_bytes": pdf_bytes,
                "pdf_filename": f"forensic_report_{now.strftime('%Y%m%d_%H%M%S')}.pdf",
            }
            last_res = st.session_state["last_result"]

        # STEP 05 — Results and Report
        if last_res is not None:
            st.divider()
            st.subheader("STEP 05 — Results and Report")
            _render_results_view(last_res)
            st.divider()
            _render_downloads(last_res)

    elif nav_section == "Investigation Results":
        _render_header(st.session_state.get("active_dataset_summary"), last_res)
        if last_res is None:
            st.info("No active investigation results yet. Run an investigation from 'New Investigation'.")
        else:
            _render_results_view(last_res)

    elif nav_section == "Evidence and Reports":
        _render_header(st.session_state.get("active_dataset_summary"), last_res)
        if last_res is None:
            st.info("No reports generated yet. Run an investigation from 'New Investigation'.")
        else:
            _render_downloads(last_res)
            st.divider()
            st.subheader("Plain-Text Investigation Summary")
            st.text(last_res["report_text"])

    elif nav_section == "Dataset Management":
        _render_header(st.session_state.get("active_dataset_summary"), last_res)
        st.subheader("Active Dataset Identity & Validation")
        active_sum = st.session_state.get("active_dataset_summary")
        if active_sum and active_sum.get("source_mode") != "EMPTY":
            st.json(active_sum)
        else:
            st.info("No active dataset loaded. Upload reference files or select USE LOCAL DEMONSTRATION DATASET in 'New Investigation'.")

    elif nav_section == "System Information":
        _render_header(st.session_state.get("active_dataset_summary"), last_res)
        st.subheader("System Diagnostics & Supported Formats")
        ocr = check_ocr_availability()
        st.write(f"**Supported Document Formats:** {', '.join(sorted(SUPPORTED_EXTENSIONS))}")
        st.write("**Supported Dataset Formats:** JSON (all datasets); CSV and XLSX (Questions and Centres)")
        st.write(f"**Maximum Upload Size:** {MAX_UPLOAD_BYTES // (1024 * 1024)} MB (synchronized between Streamlit server config and backend ingestion)")
        st.write(f"**OCR Engine Status:** {ocr['message']}")
        st.write("**Cryptographic Verification:** Ed25519 over deterministic canonical JSON (`sort_keys=True`, compact separators); signed payloads are never altered before verification.")
        st.write("**Security Controls:** Magic-byte file inspection, ZIP-bomb size/entry limits, path-name sanitization, no execution of uploaded files, and no secret/private-key logging.")


if __name__ == "__main__":
    main()
