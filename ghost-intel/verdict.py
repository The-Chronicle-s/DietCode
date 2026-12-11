VERDICT_CATEGORIES = (
    "NO_MATCH_FOUND",
    "INSUFFICIENT_EVIDENCE",
    "CONTENT_ASSOCIATION_FOUND",
    "POSSIBLE_CENTRE_ASSOCIATION",
    "CORROBORATED_CENTRE_ASSOCIATION",
)


def determine_verdict(center_assessment: dict) -> dict:
    """Determine a responsible investigation verdict from structured centre assessment."""
    total_matched = center_assessment.get("total_matched_questions", 0)
    center_results = center_assessment.get("center_results", [])
    unique_qids = center_assessment.get("unique_question_ids", [])
    shared_qids = center_assessment.get("shared_question_ids", [])
    distinct_unique_centers = center_assessment.get("distinct_unique_centers", [])
    genuine_mixed_sources = center_assessment.get("genuine_mixed_sources", False)
    competing_candidates = center_assessment.get("competing_candidates", [])
    missing_evidence = center_assessment.get("missing_evidence", [])

    if total_matched == 0:
        return {
            "category": "NO_MATCH_FOUND",
            "summary": "No meaningful questions could be matched against the question bank.",
            "primary_center": None,
            "competing_candidates": [],
            "missing_evidence": missing_evidence,
        }

    associated_centers = [r for r in center_results if r["associated_count"] > 0]
    if not associated_centers:
        return {
            "category": "INSUFFICIENT_EVIDENCE",
            "summary": (
                f"{total_matched} question(s) matched the bank, but none are assigned "
                "to any centre in the provided centres dataset."
            ),
            "primary_center": None,
            "competing_candidates": [],
            "missing_evidence": missing_evidence,
        }

    # Check for verified independent evidence (watermarks, signed IDs, audit records).
    corroborated = [
        r
        for r in associated_centers
        if len(r["verified_evidence"]) > 0 and r["associated_count"] >= 2
    ]
    if len(corroborated) == 1:
        top = corroborated[0]
        ev_labels = ", ".join(ev["evidence_type"] for ev in top["verified_evidence"])
        return {
            "category": "CORROBORATED_CENTRE_ASSOCIATION",
            "summary": (
                f"Corroborated association with Centre {top['center_id']} "
                f"({top['associated_count']}/{total_matched} matched questions; "
                f"verified independent evidence: {ev_labels}). "
                f"Note: corroborated centre association does not prove individual responsibility."
            ),
            "primary_center": top["center_id"],
            "competing_candidates": competing_candidates,
            "missing_evidence": [],
        }

    if len(corroborated) > 1:
        cids = ", ".join(r["center_id"] for r in corroborated)
        return {
            "category": "CONTENT_ASSOCIATION_FOUND",
            "summary": (
                f"Verified independent evidence and question matches point to multiple "
                f"competing centres ({cids}); further investigation is required."
            ),
            "primary_center": None,
            "competing_candidates": competing_candidates,
            "missing_evidence": [],
        }

    # Single matched question: never produce a high-confidence or possible-centre attribution.
    if total_matched == 1:
        qid = center_assessment["deduped_question_ids"][0]
        if shared_qids:
            owners = ", ".join(competing_candidates)
            return {
                "category": "INSUFFICIENT_EVIDENCE",
                "summary": (
                    f"Only 1 question matched (ID {qid}), and it is shared across multiple "
                    f"centres ({owners}). A shared question cannot uniquely identify a source centre."
                ),
                "primary_center": None,
                "competing_candidates": competing_candidates,
                "missing_evidence": missing_evidence,
            }
        owner = distinct_unique_centers[0] if distinct_unique_centers else "unknown"
        return {
            "category": "INSUFFICIENT_EVIDENCE",
            "summary": (
                f"Only 1 question matched (ID {qid}, assigned to Centre {owner}). "
                "A single question match without independent evidence is insufficient "
                "to attribute a leak to a source centre."
            ),
            "primary_center": None,
            "competing_candidates": competing_candidates,
            "missing_evidence": missing_evidence,
        }

    # Multiple matched questions, but all are shared across multiple centres.
    if not unique_qids:
        owners = ", ".join(competing_candidates)
        return {
            "category": "INSUFFICIENT_EVIDENCE",
            "summary": (
                f"All {total_matched} matched questions ({shared_qids}) are shared across "
                f"multiple centres ({owners}). Shared-question overlap alone cannot "
                "uniquely identify a source centre."
            ),
            "primary_center": None,
            "competing_candidates": competing_candidates,
            "missing_evidence": missing_evidence,
        }

    # Genuine multi-source evidence: unique questions belong to different centres.
    if genuine_mixed_sources:
        owners = ", ".join(distinct_unique_centers)
        return {
            "category": "CONTENT_ASSOCIATION_FOUND",
            "summary": (
                f"Question-level mappings show unique assignments from multiple distinct "
                f"centres ({owners}), indicating possible mixed-source content. "
                "No single source centre can be confirmed without independent evidence."
            ),
            "primary_center": None,
            "competing_candidates": competing_candidates,
            "missing_evidence": missing_evidence,
        }

    # Multiple matched questions with unique assignment(s) pointing to a single candidate centre,
    # but lacking independent centre evidence.
    target_center = distinct_unique_centers[0]
    target_row = next(r for r in associated_centers if r["center_id"] == target_center)
    return {
        "category": "POSSIBLE_CENTRE_ASSOCIATION",
        "summary": (
            f"{target_row['associated_count']} of {total_matched} matched questions are "
            f"associated with Centre {target_center} (including {target_row['unique_count']} "
            f"unique question(s): {target_row['unique_question_ids']}), indicating a potential "
            "centre association. Independent corroboration is required before attributing leak origin."
        ),
        "primary_center": target_center,
        "competing_candidates": competing_candidates,
        "missing_evidence": missing_evidence,
    }


def get_verdict(ranked_centers_or_assessment) -> str:
    """Return a formatted verdict string from an assessment dict or legacy ranked list."""
    if isinstance(ranked_centers_or_assessment, dict):
        result = determine_verdict(ranked_centers_or_assessment)
        return f"{result['category']}: {result['summary']}"

    # Legacy fallback for simple [(center_id, score)] tuples: never claim High Confidence.
    if not ranked_centers_or_assessment:
        return "NO_MATCH_FOUND: No meaningful questions could be matched."
    top_center_id, top_score = ranked_centers_or_assessment[0]
    if top_score <= 0.0:
        return "INSUFFICIENT_EVIDENCE: Insufficient data to identify a source centre."
    return (
        f"CONTENT_ASSOCIATION_FOUND: Centre {top_center_id} shows question overlap "
        f"({round(top_score * 100, 1):g}%), but independent evidence is required."
    )
