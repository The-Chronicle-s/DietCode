import json
from pathlib import Path

VERIFIED_EVIDENCE_TYPES = {
    "watermark",
    "signed_assignment_id",
    "audit_record",
}

DEFAULT_REQUIRED_EVIDENCE = [
    "Verified centre-specific watermark",
    "Signed paper/assignment identifier",
    "Authenticated centre distribution or access audit record",
]


def _normalize_centers(
    centers: dict[str, list[int]] | list[dict],
) -> dict[str, set[int]]:
    """Normalize dict or list-of-dicts center definitions into {center_id: set(question_ids)}."""
    if isinstance(centers, dict):
        return {
            str(center_id): set(q_ids or [])
            for center_id, q_ids in centers.items()
        }
    if isinstance(centers, list):
        return {
            str(item["center_id"]): set(item.get("question_ids", []) or [])
            for item in centers
        }
    raise TypeError("centers must be a dict or a list of {center_id, question_ids} objects.")


def _deduplicate_ids(matched_question_ids: list[int]) -> list[int]:
    """Deduplicate matched question IDs while preserving first-seen order."""
    seen: set[int] = set()
    unique_ids: list[int] = []
    for qid in matched_question_ids:
        if qid is not None and qid not in seen:
            seen.add(qid)
            unique_ids.append(qid)
    return unique_ids


def analyze_question_assignments(
    matched_question_ids: list[int],
    centers: dict[str, list[int]] | list[dict],
) -> dict:
    """Inspect how matched questions are distributed across centers (unique vs shared/common)."""
    deduped_ids = _deduplicate_ids(matched_question_ids)
    center_map = _normalize_centers(centers)
    total_centers = len(center_map)

    question_mappings: list[dict] = []
    unique_qids: list[int] = []
    shared_qids: list[int] = []
    common_paper_qids: list[int] = []
    unassigned_qids: list[int] = []
    unique_center_owners: dict[int, str] = {}

    for qid in deduped_ids:
        assigned_centers = sorted(
            cid for cid, qset in center_map.items() if qid in qset
        )
        count = len(assigned_centers)
        if count == 0:
            scope = "unassigned"
            unassigned_qids.append(qid)
        elif count == 1:
            scope = "unique"
            unique_qids.append(qid)
            unique_center_owners[qid] = assigned_centers[0]
        elif total_centers > 1 and count == total_centers:
            scope = "common_paper"
            shared_qids.append(qid)
            common_paper_qids.append(qid)
        else:
            scope = "shared"
            shared_qids.append(qid)

        question_mappings.append(
            {
                "question_id": qid,
                "assigned_centers": assigned_centers,
                "center_count": count,
                "assignment_scope": scope,
            }
        )

    # Genuine multi-source evidence exists only when unique questions map to >1 distinct center.
    distinct_unique_centers = sorted(set(unique_center_owners.values()))
    genuine_mixed_sources = len(distinct_unique_centers) > 1

    return {
        "deduped_question_ids": deduped_ids,
        "question_mappings": question_mappings,
        "unique_question_ids": unique_qids,
        "shared_question_ids": shared_qids,
        "common_paper_question_ids": common_paper_qids,
        "unassigned_question_ids": unassigned_qids,
        "unique_center_owners": unique_center_owners,
        "distinct_unique_centers": distinct_unique_centers,
        "genuine_mixed_sources": genuine_mixed_sources,
    }


def _collect_verified_evidence(
    evidence_records: list[dict] | None,
    valid_center_ids: set[str],
) -> dict[str, list[dict]]:
    """Filter external Set A / Set B evidence records to verified, recognized entries.

    Expected record schema (integration interface):
      {
        "center_id": "C003",
        "evidence_type": "watermark" | "signed_assignment_id" | "audit_record",
        "verified": True,
        "detail": "Optional description or reference ID"
      }
    """
    verified_by_center: dict[str, list[dict]] = {cid: [] for cid in valid_center_ids}
    if not evidence_records:
        return verified_by_center

    for record in evidence_records:
        if not isinstance(record, dict):
            continue
        cid = str(record.get("center_id", ""))
        etype = record.get("evidence_type", "")
        if (
            cid in verified_by_center
            and record.get("verified") is True
            and etype in VERIFIED_EVIDENCE_TYPES
        ):
            verified_by_center[cid].append(
                {
                    "evidence_type": etype,
                    "detail": record.get("detail", ""),
                }
            )
    return verified_by_center


def assess_centers(
    matched_question_ids: list[int],
    centers: dict[str, list[int]] | list[dict],
    evidence_records: list[dict] | None = None,
) -> dict:
    """Evaluate all candidate centres with unique/shared breakdown and independent evidence."""
    center_map = _normalize_centers(centers)
    assignment_info = analyze_question_assignments(matched_question_ids, center_map)
    deduped_ids = assignment_info["deduped_question_ids"]
    total_matched = len(deduped_ids)

    unique_set = set(assignment_info["unique_question_ids"])
    shared_set = set(assignment_info["shared_question_ids"])
    verified_by_center = _collect_verified_evidence(evidence_records, set(center_map.keys()))

    center_results: list[dict] = []
    for cid, assigned_qids in center_map.items():
        associated_qids = [qid for qid in deduped_ids if qid in assigned_qids]
        center_unique_qids = [qid for qid in associated_qids if qid in unique_set]
        center_shared_qids = [qid for qid in associated_qids if qid in shared_set]

        associated_count = len(associated_qids)
        unique_count = len(center_unique_qids)
        shared_count = len(center_shared_qids)
        association_pct = (
            round((associated_count / total_matched) * 100.0, 2)
            if total_matched > 0
            else 0.0
        )

        verified_evidence = verified_by_center.get(cid, [])
        supporting_evidence = []
        if unique_count > 0:
            supporting_evidence.append(
                f"{unique_count} unique question(s) assigned only to {cid}: {center_unique_qids}"
            )
        if shared_count > 0:
            supporting_evidence.append(
                f"{shared_count} shared question(s) also assigned to other centres: {center_shared_qids}"
            )
        for ev in verified_evidence:
            detail = f" ({ev['detail']})" if ev["detail"] else ""
            supporting_evidence.append(f"Verified {ev['evidence_type']}{detail}")

        center_results.append(
            {
                "center_id": cid,
                "associated_count": associated_count,
                "unique_count": unique_count,
                "shared_count": shared_count,
                "association_pct": association_pct,
                "associated_question_ids": associated_qids,
                "unique_question_ids": center_unique_qids,
                "shared_question_ids": center_shared_qids,
                "verified_evidence": verified_evidence,
                "supporting_evidence": supporting_evidence,
                "competing_centers": [],
            }
        )

    # Sort candidates by verified evidence count, unique count, associated count, then center_id.
    # Note: sorting orders candidates for display; it does NOT imply proof of leak origin.
    center_results.sort(
        key=lambda r: (
            len(r["verified_evidence"]),
            r["unique_count"],
            r["associated_count"],
            r["center_id"],
        ),
        reverse=True,
    )
    # Re-sort ties in center_id ascending for deterministic display.
    center_results.sort(
        key=lambda r: (
            -len(r["verified_evidence"]),
            -r["unique_count"],
            -r["associated_count"],
            r["center_id"],
        )
    )

    associated_candidates = [r for r in center_results if r["associated_count"] > 0]
    for r in center_results:
        r["competing_centers"] = [
            other["center_id"]
            for other in associated_candidates
            if other["center_id"] != r["center_id"]
        ]

    has_any_verified_evidence = any(
        len(r["verified_evidence"]) > 0 for r in center_results
    )
    missing_evidence = [] if has_any_verified_evidence else list(DEFAULT_REQUIRED_EVIDENCE)

    return {
        "total_matched_questions": total_matched,
        "center_results": center_results,
        "competing_candidates": [r["center_id"] for r in associated_candidates],
        "has_verified_evidence": has_any_verified_evidence,
        "missing_evidence": missing_evidence,
        **assignment_info,
    }


def score_centers(
    matched_question_ids: list[int],
    centers: dict[str, list[int]] | list[dict],
) -> list[tuple[str, float]]:
    """Return deduplicated (center_id, overlap_fraction) pairs sorted highest to lowest.

    Retained for backward compatibility; use assess_centers() for full attribution analysis.
    """
    matched_set = set(_deduplicate_ids(matched_question_ids))
    total_matched = len(matched_set)
    center_map = _normalize_centers(centers)

    results = []
    for center_id, assigned_ids in center_map.items():
        if total_matched == 0:
            score = 0.0
        else:
            overlap_count = len(matched_set & assigned_ids)
            score = round(overlap_count / total_matched, 4)
        results.append((center_id, score))

    results.sort(key=lambda item: (-item[1], item[0]))
    return results


if __name__ == "__main__":
    centers_path = Path(__file__).parent / "centers.json"
    with open(centers_path, "r", encoding="utf-8") as f:
        centers_data = json.load(f)

    sample_leaked_ids = [7, 1, 11]
    assessment = assess_centers(sample_leaked_ids, centers_data)
    print(f"Leaked question IDs (deduped): {assessment['deduped_question_ids']}")
    for row in assessment["center_results"]:
        print(
            f"  {row['center_id']}: assoc={row['associated_count']}/{assessment['total_matched_questions']} "
            f"({row['association_pct']}%), unique={row['unique_count']}, shared={row['shared_count']}"
        )
