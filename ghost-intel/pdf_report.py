from datetime import datetime
import io
import logging
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    LongTable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)

logger = logging.getLogger(__name__)

NAVY = colors.HexColor("#111317")
SLATE = colors.HexColor("#4B5563")
LIGHT_BG = colors.HexColor("#F3F4F6")
BORDER_GRAY = colors.HexColor("#D1D5DB")
TEXT_DARK = colors.HexColor("#111317")

# Strict PDF cell & table presentation limits (full data remains in JSON export)
DEFAULT_MAX_CELL_CHARS = 420
DEFAULT_MAX_LIST_ITEMS = 5
DEFAULT_MAX_TIMELINE_ITEMS = 10
DEFAULT_MAX_MATCH_ROWS = 8
DEFAULT_MAX_CENTRE_ROWS = 5
SAFE_FRAME_HEIGHT_PT = 640.0


def _truncate_text(text: str | None, max_chars: int = DEFAULT_MAX_CELL_CHARS) -> str:
    """Truncate overly long text so a single table row never exceeds page frame height."""
    if text is None:
        return ""
    s = str(text)
    if len(s) <= max_chars:
        return s
    return f"{s[:max_chars]} ... [truncated; {len(s)} chars total]"


def _format_nested_value(
    value: Any,
    max_depth: int = 2,
    max_items: int = DEFAULT_MAX_LIST_ITEMS,
    max_chars: int = DEFAULT_MAX_CELL_CHARS,
) -> str:
    """Safely format nested lists, dicts, sets, tuples, datetimes, and arbitrary objects."""
    if value is None:
        return "None"
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (bool, int, float)):
        return str(value)
    if isinstance(value, str):
        return _truncate_text(value, max_chars=max_chars)
    if max_depth <= 0:
        return "[nested data; see JSON export]"

    if isinstance(value, dict):
        if not value:
            return "{}"
        items = list(value.items())
        parts = [
            f"{_truncate_text(str(k), 40)}={_format_nested_value(v, max_depth - 1, max_items=3, max_chars=80)}"
            for k, v in items[:max_items]
        ]
        summary = "; ".join(parts)
        if len(items) > max_items:
            summary += f" ... (+{len(items) - max_items} more; {len(items)} total)"
        return _truncate_text(summary, max_chars=max_chars)

    if isinstance(value, (list, tuple, set)):
        seq = sorted(value, key=str) if isinstance(value, set) else list(value)
        if not seq:
            return "None"
        parts = [
            _format_nested_value(item, max_depth - 1, max_items=3, max_chars=80)
            for item in seq[:max_items]
        ]
        summary = ", ".join(parts)
        if len(seq) > max_items:
            summary += f" ... (+{len(seq) - max_items} more; {len(seq)} total)"
        return _truncate_text(summary, max_chars=max_chars)

    return _truncate_text(repr(value), max_chars=max_chars)


def _format_bounded_list(
    items: list | tuple | set | None,
    max_items: int = DEFAULT_MAX_LIST_ITEMS,
    empty_label: str = "None",
    sep: str = ", ",
    max_chars: int = DEFAULT_MAX_CELL_CHARS,
) -> str:
    """Format a potentially large collection into a bounded string with omitted count."""
    if not items:
        return empty_label
    seq = sorted(items, key=str) if isinstance(items, set) else list(items)
    rendered = [
        _format_nested_value(x, max_depth=1, max_items=3, max_chars=120)
        for x in seq[:max_items]
    ]
    head = sep.join(rendered)
    if len(seq) > max_items:
        head = f"{head} ... (+{len(seq) - max_items} more; {len(seq)} total)"
    return _truncate_text(head, max_chars=max_chars)


def _normalize_pdf_cell(value: Any, max_chars: int = DEFAULT_MAX_CELL_CHARS) -> str:
    """Universal cell-safety normalizer applied to every table cell before ReportLab rendering."""
    if value is None:
        return "Not Available"
    if isinstance(value, Paragraph):
        # Extract raw text fallback if a Paragraph was somehow passed, and cap length
        return _truncate_text(getattr(value, "text", str(value)), max_chars=max_chars)
    return _format_nested_value(value, max_depth=2, max_items=DEFAULT_MAX_LIST_ITEMS, max_chars=max_chars)


def _safe_paragraph(value: Any, style: ParagraphStyle, max_chars: int = DEFAULT_MAX_CELL_CHARS) -> Paragraph:
    """Normalize, XML-escape, and wrap any cell value into a ReportLab Paragraph."""
    normalized = _normalize_pdf_cell(value, max_chars=max_chars)
    safe = escape(normalized).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    """Render short narrative text safely with explicit basic inline HTML where already escaped."""
    safe = str(text) if text is not None else "Not Available"
    return Paragraph(safe.replace("\n", "<br/>"), style)


def _format_mod_details(word_diff: dict | None) -> str:
    if not isinstance(word_diff, dict) or not word_diff.get("has_changes"):
        return "None"
    parts = []
    if word_diff.get("added_words"):
        parts.append(f"Added: {_format_bounded_list(word_diff['added_words'], max_items=5, max_chars=120)}")
    if word_diff.get("removed_words"):
        parts.append(f"Removed: {_format_bounded_list(word_diff['removed_words'], max_items=5, max_chars=120)}")
    if word_diff.get("replaced_words"):
        reps = [
            f"'{_truncate_text(r.get('original', ''), 30)}' -> '{_truncate_text(r.get('leaked', ''), 30)}'"
            for r in list(word_diff["replaced_words"])[:4]
            if isinstance(r, dict)
        ]
        if len(word_diff["replaced_words"]) > 4:
            reps.append(f"(+{len(word_diff['replaced_words']) - 4} more)")
        parts.append(f"Replaced: {', '.join(reps)}")
    return _truncate_text("; ".join(parts) if parts else "None", max_chars=220)


def _validate_table_rows(
    rows: list[list[Any]],
    col_widths: list[float],
    table_name: str,
    max_cell_chars: int = DEFAULT_MAX_CELL_CHARS,
) -> list[list[str]]:
    """Validate row/column geometry and normalize every cell before building a LongTable."""
    if not rows:
        raise ValueError(f"{table_name}: cannot build empty table.")
    expected_cols = len(col_widths)
    if expected_cols == 0:
        raise ValueError(f"{table_name}: col_widths cannot be empty.")

    safe_rows: list[list[str]] = []
    for r_idx, row in enumerate(rows):
        row_list = list(row) if isinstance(row, (list, tuple)) else [row]
        if len(row_list) < expected_cols:
            row_list.extend([""] * (expected_cols - len(row_list)))
        elif len(row_list) > expected_cols:
            logger.warning("%s row %d had %d cols (expected %d); truncating extra cells.", table_name, r_idx, len(row_list), expected_cols)
            row_list = row_list[:expected_cols]
        safe_rows.append([_normalize_pdf_cell(cell, max_chars=max_cell_chars) for cell in row_list])
    return safe_rows


def _diagnose_table_dimensions(table: LongTable, col_widths: list[float], table_name: str) -> tuple[int, int, float]:
    """Measure row heights prior to doc.build() to detect oversized rows early."""
    total_w = sum(col_widths)
    _, _ = table.wrap(total_w, SAFE_FRAME_HEIGHT_PT)
    row_heights = getattr(table, "_rowHeights", []) or []
    tallest = max((h for h in row_heights if isinstance(h, (int, float))), default=0.0)
    if tallest > SAFE_FRAME_HEIGHT_PT:
        logger.warning("%s tallest row %.1f pt exceeds safe frame %.1f pt.", table_name, tallest, SAFE_FRAME_HEIGHT_PT)
    return len(row_heights), len(col_widths), float(tallest)


def generate_forensic_pdf_report(
    investigation_id: str,
    generated_at: str,
    source_label: str,
    doc_match: dict,
    match_confidence: dict,
    center_assessment: dict,
    verdict_result: dict,
    set_analysis: dict | None = None,
    ingested_doc=None,
    evidence_corr: dict | None = None,
    paper_bundle=None,
) -> bytes:
    """Generate a concise 2-4 page forensic investigation PDF report and return its bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.65 * inch,
        title=f"GHOST INTEL Forensic Report - {investigation_id}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ForensicTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=21,
        textColor=NAVY,
        alignment=0,
        spaceAfter=2,
    )
    subtitle_style = ParagraphStyle(
        "ForensicSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=SLATE,
        spaceAfter=6,
    )
    h1_style = ParagraphStyle(
        "SectionH1",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=NAVY,
        spaceBefore=10,
        spaceAfter=4,
        keepWithNext=True,
    )
    body_style = ParagraphStyle(
        "BodyText",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11.5,
        textColor=TEXT_DARK,
        spaceAfter=4,
    )
    cell_style = ParagraphStyle(
        "CellText",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=10,
        textColor=TEXT_DARK,
    )
    cell_bold = ParagraphStyle(
        "CellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    def make_table(rows: list[list[Any]], col_widths: list[float], table_name: str = "ReportTable", max_cell_chars: int = DEFAULT_MAX_CELL_CHARS) -> LongTable:
        safe_text_rows = _validate_table_rows(rows, col_widths, table_name=table_name, max_cell_chars=max_cell_chars)
        formatted_rows = []
        for r_idx, row in enumerate(safe_text_rows):
            st_use = cell_bold if r_idx == 0 else cell_style
            formatted_rows.append([_safe_paragraph(cell, st_use, max_chars=max_cell_chars) for cell in row])
        t = LongTable(formatted_rows, colWidths=col_widths, repeatRows=1, splitByRow=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                    ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        _, _, tallest = _diagnose_table_dimensions(t, col_widths, table_name)
        if tallest > SAFE_FRAME_HEIGHT_PT:
            # Re-wrap with tighter cap if an unusually narrow column caused vertical growth
            tighter_cap = max(120, max_cell_chars // 2)
            tighter_rows = _validate_table_rows(rows, col_widths, table_name=table_name, max_cell_chars=tighter_cap)
            formatted_rows = [
                [_safe_paragraph(cell, cell_bold if r_idx == 0 else cell_style, max_chars=tighter_cap) for cell in row]
                for r_idx, row in enumerate(tighter_rows)
            ]
            t = LongTable(formatted_rows, colWidths=col_widths, repeatRows=1, splitByRow=1)
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                        ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
        return t

    def draw_chrome(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.setFillColor(SLATE)
        canvas_obj.drawString(
            0.6 * inch,
            LETTER[1] - 0.45 * inch,
            f"GHOST INTEL — FORENSIC INVESTIGATION REPORT ({_truncate_text(investigation_id, 40)})",
        )
        canvas_obj.drawString(0.6 * inch, 0.4 * inch, f"Generated: {_truncate_text(generated_at, 40)}")
        canvas_obj.drawRightString(
            LETTER[0] - 0.6 * inch,
            0.4 * inch,
            f"Page {canvas_obj.getPageNumber()}",
        )
        canvas_obj.restoreState()

    story = []

    # Header
    story.append(_p("GHOST INTEL — Forensic Investigation Report", title_style))
    story.append(
        _p(
            f"Investigation ID: {escape(str(investigation_id))} | Generated: {escape(str(generated_at))}",
            subtitle_style,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.5, color=NAVY, spaceAfter=6))

    # 1. Executive Investigation Summary (Page 1)
    story.append(_p("1. Executive Investigation Summary", h1_style))
    exam_id = "Not Available"
    session_id = "Not Available"
    if paper_bundle is not None and getattr(paper_bundle, "papers", None):
        exam_id = _format_bounded_list(sorted({p.exam_id for p in paper_bundle.papers}), max_items=5, max_chars=120)
        session_id = _format_bounded_list(sorted({p.exam_session_id for p in paper_bundle.papers}), max_items=5, max_chars=120)

    counts = doc_match.get("counts_by_type", {}) if isinstance(doc_match, dict) else {}
    set_summary = set_analysis.get("classification", "Not Available") if isinstance(set_analysis, dict) else "Not Available"
    all_centers = center_assessment.get("center_results", []) if isinstance(center_assessment, dict) else []
    competing_list = center_assessment.get("competing_candidates", []) if isinstance(center_assessment, dict) else []
    competing_total = len(competing_list)
    primary_center = verdict_result.get("primary_center") if isinstance(verdict_result, dict) else None
    centre_status = (
        f"Primary Candidate: {primary_center} ({len(all_centers)} evaluated; {competing_total} competing)"
        if primary_center
        else f"{len(all_centers)} centres assessed; {competing_total} competing candidates; no unique attribution established."
    )

    overview_rows = [
        ["Field", "Executive Summary"],
        ["Investigation ID / Date", f"{investigation_id} | {generated_at}"],
        ["Exam ID / Session ID", f"{exam_id} / {session_id}"],
        [
            "Uploaded Document",
            f"{ingested_doc.filename} ({ingested_doc.file_type}, {ingested_doc.file_size_bytes} bytes)"
            if ingested_doc
            else f"Direct Text Input ({len(str(source_label or ''))} chars)",
        ],
        [
            "Original File SHA-256",
            ingested_doc.sha256 if ingested_doc else "Not Available (pasted text)",
        ],
        [
            "Extraction Status",
            (
                f"{ingested_doc.status} | Pages: {ingested_doc.page_count if ingested_doc.page_count is not None else 'N/A'} | "
                f"Method: {ingested_doc.extraction_method} | OCR: {'Used' if ingested_doc.ocr_used else ('Available' if ingested_doc.ocr_available else 'Unavailable')}"
            )
            if ingested_doc
            else "SUCCESS (Direct Text Input)",
        ],
        [
            "Question Matching",
            f"Mode: {doc_match.get('match_mode', 'Matched via chunk breakdown')} | "
            f"Chunks: {doc_match.get('total_chunks', 0)} | Unique Matched: {doc_match.get('matched_count', 0)} | "
            f"Exact: {counts.get('EXACT', 0)} | Fuzzy: {counts.get('FUZZY', 0)} | "
            f"Modified: {counts.get('MODIFIED', 0)} | Semantic: {counts.get('SEMANTIC', 0)} | "
            f"Unmatched: {counts.get('UNMATCHED', 0)} | Dupes: {doc_match.get('duplicate_chunk_count', 0)} | "
            f"Ambiguous: {len(doc_match.get('ambiguous_results', []))}",
        ],
        ["Set A / Set B Finding", set_summary],
        ["Centre Attribution Status", centre_status],
        ["Final Verdict", f"{verdict_result.get('category', 'UNKNOWN')} — {verdict_result.get('summary', '')}"],
    ]
    story.append(make_table(overview_rows, [1.8 * inch, 5.5 * inch], table_name="ExecutiveSummary"))
    story.append(Spacer(1, 6))
    story.append(
        _p(
            "<b>Scope &amp; Limitations:</b> Question similarity and paper assignments alone do not prove leak origin or individual responsibility. "
            "Complete centre, question, and audit records are preserved in the structured JSON evidence export.",
            body_style,
        )
    )
    story.append(PageBreak())

    # 2. Key Matching Findings (Page 2)
    story.append(_p("2. Key Matching Findings", h1_style))
    story.append(
        _p(
            f"<b>Matching Mode:</b> {escape(str(doc_match.get('match_mode', 'Matched via chunk breakdown')))} | "
            f"<b>Matching Confidence:</b> {escape(str(match_confidence.get('level', 'UNKNOWN')))} — "
            f"{escape(_truncate_text(str(match_confidence.get('explanation', '')), 260))}",
            body_style,
        )
    )
    all_chunks = doc_match.get("chunk_results", [])
    matched_chunks = [r for r in all_chunks if isinstance(r, dict) and r.get("matched_question_id") is not None]
    unmatched_chunks = [r for r in all_chunks if isinstance(r, dict) and r.get("matched_question_id") is None]
    selected_chunks = (matched_chunks + unmatched_chunks)[:DEFAULT_MAX_MATCH_ROWS]

    q_rows: list[list[Any]] = [
        ["Leaked Excerpt", "ID", "Original Reference", "Type", "Similarity", "Modifications", "Source Ref"]
    ]
    seg_refs = (
        [s.get("source_ref", "") for s in ingested_doc.segments if isinstance(s, dict)]
        if ingested_doc and getattr(ingested_doc, "segments", None)
        else []
    )
    default_ref = _format_bounded_list(seg_refs, max_items=3, empty_label="Direct Input", max_chars=90)
    for r in selected_chunks:
        q_rows.append(
            [
                _truncate_text(r.get("leaked_text", ""), max_chars=180),
                str(r["matched_question_id"]) if r.get("matched_question_id") is not None else "UNMATCHED",
                _truncate_text(r.get("original_text"), max_chars=180) if r.get("original_text") else "Not Available",
                f"{r.get('match_type', 'UNKNOWN')}\n({r.get('match_mode', doc_match.get('match_mode', 'Matched via chunk breakdown'))})",
                f"E:{float(r.get('exact_score', 0.0)):.2f}\nF:{float(r.get('fuzzy_score', 0.0)):.2f}\nS:{float(r.get('semantic_score', 0.0)):.2f}",
                _format_mod_details(r.get("word_diff")),
                default_ref,
            ]
        )
    if not selected_chunks:
        story.append(_p("No question chunks extracted.", body_style))
    else:
        story.append(
            make_table(
                q_rows,
                [1.55 * inch, 0.45 * inch, 1.55 * inch, 0.7 * inch, 0.7 * inch, 1.35 * inch, 1.0 * inch],
                table_name="KeyMatchingFindings",
                max_cell_chars=240,
            )
        )
        if len(all_chunks) > len(selected_chunks):
            story.append(
                _p(
                    f"<i>Showing {len(selected_chunks)} representative item(s) of {len(all_chunks)} total chunks "
                    f"({len(all_chunks) - len(selected_chunks)} omitted; see JSON export for all items).</i>",
                    body_style,
                )
            )
    story.append(PageBreak())

    # 3. Source Attribution & Evidence (Page 3 - Compact Summary, never 501 rows)
    story.append(_p("3. Source Attribution &amp; Evidence", h1_style))
    if isinstance(set_analysis, dict):
        set_rows = [
            ["Set A / B Attribute", "Finding"],
            ["Set Classification", set_analysis.get("classification", "UNKNOWN")],
            ["Summary", _truncate_text(set_analysis.get("explanation", ""), 260)],
            ["Set A-Only QIDs", _format_bounded_list(set_analysis.get("set_a_only_question_ids"), max_items=5)],
            ["Set B-Only QIDs", _format_bounded_list(set_analysis.get("set_b_only_question_ids"), max_items=5)],
            ["Shared A/B QIDs", _format_bounded_list(set_analysis.get("both_set_question_ids"), max_items=5)],
            ["Paper Versions", _format_bounded_list(set_analysis.get("matched_paper_versions"), max_items=5)],
            ["Set B Active Centres", _format_bounded_list(set_analysis.get("set_b_active_centers"), max_items=5)],
            ["Missing Activation Centres", _format_bounded_list(set_analysis.get("missing_activation_centers"), max_items=5)],
        ]
        story.append(make_table(set_rows, [1.8 * inch, 5.5 * inch], table_name="SetABSummary"))
    else:
        story.append(_p("Set A / Set B paper records: Not Available.", body_style))
    story.append(Spacer(1, 5))

    # Concise Centre Attribution Summary (never renders 500 repetitive rows)
    total_matched = center_assessment.get("total_matched_questions", 0)
    unique_qids = center_assessment.get("unique_question_ids", [])
    shared_qids = center_assessment.get("shared_question_ids", [])
    attr_summary_rows = [
        ["Centre Attribution Metric", "Summary"],
        ["Centres Assessed", str(len(all_centers))],
        ["Competing Candidates", _format_bounded_list(competing_list, max_items=5)],
        ["Unique vs. Shared Qs", f"Unique QIDs: {len(unique_qids)} | Shared QIDs: {len(shared_qids)} (of {total_matched} matched)"],
        ["Attribution Status", centre_status],
    ]
    story.append(make_table(attr_summary_rows, [1.8 * inch, 5.5 * inch], table_name="CentreAttributionSummary"))
    story.append(Spacer(1, 4))

    if total_matched > 0 and all_centers:
        shown_centers = all_centers[:DEFAULT_MAX_CENTRE_ROWS]
        c_rows: list[list[Any]] = [
            ["Centre", "Assoc", "Unique", "Shared", "% Match", "Supporting Evidence", "Competing"]
        ]
        for row in shown_centers:
            c_rows.append(
                [
                    row.get("center_id", "UNKNOWN"),
                    f"{row.get('associated_count', 0)}/{total_matched}",
                    str(row.get("unique_count", 0)),
                    str(row.get("shared_count", 0)),
                    f"{float(row.get('association_pct', 0.0)):.1f}%",
                    _format_bounded_list(row.get("supporting_evidence"), max_items=5, sep="; ", max_chars=240),
                    _format_bounded_list(row.get("competing_centers"), max_items=5, sep=", ", max_chars=180),
                ]
            )
        story.append(
            make_table(
                c_rows,
                [0.65 * inch, 0.55 * inch, 0.55 * inch, 0.55 * inch, 0.65 * inch, 3.15 * inch, 1.2 * inch],
                table_name="TopCentreCandidates",
                max_cell_chars=240,
            )
        )
        if len(all_centers) > len(shown_centers):
            story.append(
                _p(
                    f"<i>Showing top {len(shown_centers)} relevant candidate(s) of {len(all_centers)} evaluated centres "
                    f"({len(all_centers) - len(shown_centers)} omitted; complete centre records are in the JSON export).</i>",
                    body_style,
                )
            )

    if isinstance(evidence_corr, dict):
        story.append(Spacer(1, 4))
        wm_res = evidence_corr.get("watermark_result", {}) or {}
        sa_res = evidence_corr.get("signed_assignment_results", []) or []
        au_res = evidence_corr.get("audit_results", []) or []
        ev_rows = [
            ["Independent Evidence Check", "Result"],
            ["Watermark Verification", f"{wm_res.get('status', 'UNKNOWN')} — {_truncate_text(wm_res.get('detail', ''), 220)}"],
            [
                "Signed Assignment Verification",
                _format_bounded_list(
                    [f"{s.get('assignment_id')}: {s.get('status')}" for s in sa_res if isinstance(s, dict)],
                    max_items=5,
                    empty_label="Not Available",
                    sep="; ",
                ),
            ],
            [
                "Audit Record Verification",
                _format_bounded_list(
                    [f"{a.get('event_id')}: {a.get('status')}" for a in au_res if isinstance(a, dict)],
                    max_items=5,
                    empty_label="Not Available",
                    sep="; ",
                ),
            ],
            ["Supporting Evidence", _format_bounded_list(evidence_corr.get("supporting_evidence"), max_items=5, sep="; ")],
            ["Conflicting Evidence", _format_bounded_list(evidence_corr.get("conflicting_evidence"), max_items=5, sep="; ")],
            ["Missing Evidence", _format_bounded_list(evidence_corr.get("missing_evidence"), max_items=5, sep="; ")],
        ]
        story.append(make_table(ev_rows, [2.0 * inch, 5.3 * inch], table_name="IndependentEvidence"))
    story.append(Spacer(1, 5))

    # Key Timeline Events (bounded to 10)
    story.append(_p("Key Evidence Timeline Events", h1_style))
    timeline = evidence_corr.get("timeline", []) if isinstance(evidence_corr, dict) else []
    if timeline:
        shown_timeline = timeline[:DEFAULT_MAX_TIMELINE_ITEMS]
        t_rows: list[list[Any]] = [["Timestamp", "Event", "Centre", "Source", "Verification Status"]]
        for t in shown_timeline:
            if not isinstance(t, dict):
                continue
            t_rows.append(
                [
                    t.get("timestamp") or "Missing",
                    _truncate_text(t.get("event", ""), max_chars=120),
                    t.get("center_id", "System"),
                    t.get("source", "unknown"),
                    t.get("verification_status", "UNVERIFIED"),
                ]
            )
        story.append(
            make_table(
                t_rows,
                [1.5 * inch, 2.5 * inch, 0.8 * inch, 1.1 * inch, 1.4 * inch],
                table_name="EvidenceTimeline",
                max_cell_chars=160,
            )
        )
        if len(timeline) > len(shown_timeline):
            story.append(
                _p(
                    f"<i>Showing {len(shown_timeline)} of {len(timeline)} timeline event(s) "
                    f"({len(timeline) - len(shown_timeline)} omitted; see JSON export).</i>",
                    body_style,
                )
            )
    else:
        story.append(_p("Chronological Timeline: Not Available.", body_style))
    story.append(Spacer(1, 5))

    # 4. Qualifications & Final Conclusion
    story.append(_p("4. Qualifications &amp; Final Conclusion", h1_style))
    conc_rows = [
        ["Conclusion Element", "Assessment"],
        ["Final Verdict", f"{verdict_result.get('category', 'UNKNOWN')}: {_truncate_text(verdict_result.get('summary', ''), 320)}"],
        [
            "Verified Facts",
            _format_bounded_list(
                evidence_corr.get("supporting_evidence") if isinstance(evidence_corr, dict) else None,
                max_items=5,
                empty_label="Question-bank / assignment overlap only (no independent cryptographic corroboration).",
                sep="; ",
            ),
        ],
        [
            "Possible Explanations",
            _format_bounded_list(verdict_result.get("competing_candidates"), max_items=5, sep=", "),
        ],
        [
            "Missing Information",
            _format_bounded_list(verdict_result.get("missing_evidence"), max_items=5, sep="; "),
        ],
        [
            "Limitations & Uncertainty",
            "Text similarity and paper assignments alone do not prove leak origin or individual responsibility. "
            "Unmatched items may reflect fabricated questions, heavy paraphrasing, OCR errors, or missing bank items.",
        ],
    ]
    story.append(make_table(conc_rows, [1.8 * inch, 5.5 * inch], table_name="FinalConclusion"))

    doc.build(story, onFirstPage=draw_chrome, onLaterPages=draw_chrome)
    return buf.getvalue()
