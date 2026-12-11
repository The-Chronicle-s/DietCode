from dataclasses import dataclass, field
from datetime import datetime
import json
from pathlib import Path
from typing import Any

VALID_SET_TYPES = {"A", "B"}
VALID_ACTIVATION_REASONS = {
    "PRIMARY_SET_A_RELEASE",
    "SET_A_FAILURE",
    "BACKUP_SET_B_FALLBACK",
}
LIFECYCLE_STATES = ("PREPARED", "ASSIGNED", "DELIVERED", "ACTIVATED")


def _parse_iso_timestamp(value: str | None, field_name: str, context: str) -> datetime | None:
    """Validate and parse an ISO-8601 timestamp string."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}: '{field_name}' must be a non-empty ISO-8601 timestamp string.")
    normalized = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"{context}: invalid timestamp for '{field_name}' ({value!r}): {exc}") from exc


@dataclass
class PaperRecord:
    """Metadata for a generated Set A or Set B examination paper version."""

    exam_id: str
    exam_session_id: str
    paper_id: str
    paper_version: str
    set_type: str
    question_ids: list[int]
    question_count: int
    topic_distribution: dict[str, int]
    generated_at: str
    created_at: str
    paper_status: str
    content_fingerprint: str | None = None


@dataclass
class CenterAssignmentRecord:
    """Assignment and delivery record linking a paper version to an examination centre."""

    assignment_id: str
    exam_id: str
    center_id: str
    paper_id: str
    paper_version: str
    set_type: str
    assigned_at: str
    delivery_status: str
    assignment_status: str
    delivered_at: str | None = None
    received_at: str | None = None


@dataclass
class ActivationRecord:
    """Activation history record for a paper version at an examination centre."""

    activation_id: str
    exam_id: str
    center_id: str
    paper_id: str
    paper_version: str
    set_type: str
    activated_at: str
    activation_reason: str
    activation_status: str
    authorization_reference: str | None = None
    exam_session_id: str | None = None


@dataclass
class PaperIntegrationBundle:
    """Validated container for upstream Set A / Set B paper, assignment, and activation records."""

    papers: list[PaperRecord] = field(default_factory=list)
    assignments: list[CenterAssignmentRecord] = field(default_factory=list)
    activations: list[ActivationRecord] = field(default_factory=list)
    synthetic_test_data: bool = False
    schema_version: str = "1.0"


def validate_and_load_bundle(
    raw_bundle: dict[str, Any],
    known_question_ids: set[int] | None = None,
    known_center_ids: set[str] | None = None,
) -> PaperIntegrationBundle:
    """Validate and parse an upstream Set A / Set B JSON bundle into typed records.

    Raises ValueError with explicit diagnostic details on any schema, reference,
    timestamp, duplicate-ID, or single-active-paper violation.
    """
    if not isinstance(raw_bundle, dict):
        raise ValueError("Paper integration bundle must be a JSON object.")

    raw_papers = raw_bundle.get("papers")
    raw_assignments = raw_bundle.get("assignments")
    raw_activations = raw_bundle.get("activations")

    if not isinstance(raw_papers, list):
        raise ValueError("Bundle must contain a 'papers' list.")
    if not isinstance(raw_assignments, list):
        raise ValueError("Bundle must contain an 'assignments' list.")
    if not isinstance(raw_activations, list):
        raise ValueError("Bundle must contain an 'activations' list.")

    papers: list[PaperRecord] = []
    papers_by_id: dict[str, PaperRecord] = {}

    paper_required = {
        "exam_id",
        "exam_session_id",
        "paper_id",
        "paper_version",
        "set_type",
        "question_ids",
        "question_count",
        "topic_distribution",
        "generated_at",
        "created_at",
        "paper_status",
    }

    for idx, item in enumerate(raw_papers):
        ctx = f"papers[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be a JSON object.")
        missing = sorted(paper_required - set(item.keys()))
        if missing:
            raise ValueError(f"{ctx} is missing required fields: {', '.join(missing)}.")

        set_type = str(item["set_type"]).upper()
        if set_type not in VALID_SET_TYPES:
            raise ValueError(f"{ctx}: invalid set_type {item['set_type']!r}; must be 'A' or 'B'.")

        paper_id = str(item["paper_id"])
        if paper_id in papers_by_id:
            raise ValueError(f"{ctx}: duplicate paper_id {paper_id!r}.")

        qids = item["question_ids"]
        if not isinstance(qids, list) or not all(isinstance(q, int) for q in qids):
            raise ValueError(f"{ctx}: 'question_ids' must be a list of integer question IDs.")

        if known_question_ids is not None:
            unknown_qids = sorted(set(qids) - known_question_ids)
            if unknown_qids:
                raise ValueError(f"{ctx}: unknown question_ids {unknown_qids} not found in question bank.")

        if not isinstance(item["topic_distribution"], dict):
            raise ValueError(f"{ctx}: 'topic_distribution' must be a JSON object.")

        _parse_iso_timestamp(item["generated_at"], "generated_at", ctx)
        _parse_iso_timestamp(item["created_at"], "created_at", ctx)

        rec = PaperRecord(
            exam_id=str(item["exam_id"]),
            exam_session_id=str(item["exam_session_id"]),
            paper_id=paper_id,
            paper_version=str(item["paper_version"]),
            set_type=set_type,
            question_ids=list(qids),
            question_count=int(item["question_count"]),
            topic_distribution=dict(item["topic_distribution"]),
            generated_at=str(item["generated_at"]),
            created_at=str(item["created_at"]),
            paper_status=str(item["paper_status"]),
            content_fingerprint=item.get("content_fingerprint"),
        )
        papers.append(rec)
        papers_by_id[paper_id] = rec

    assignments: list[CenterAssignmentRecord] = []
    seen_assignment_keys: dict[tuple[str, str, str], str] = {}
    assign_required = {
        "assignment_id",
        "exam_id",
        "center_id",
        "paper_id",
        "paper_version",
        "set_type",
        "assigned_at",
        "delivery_status",
        "assignment_status",
    }

    for idx, item in enumerate(raw_assignments):
        ctx = f"assignments[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be a JSON object.")
        missing = sorted(assign_required - set(item.keys()))
        if missing:
            raise ValueError(f"{ctx} is missing required fields: {', '.join(missing)}.")

        set_type = str(item["set_type"]).upper()
        if set_type not in VALID_SET_TYPES:
            raise ValueError(f"{ctx}: invalid set_type {item['set_type']!r}; must be 'A' or 'B'.")

        center_id = str(item["center_id"])
        if known_center_ids is not None and center_id not in known_center_ids:
            raise ValueError(f"{ctx}: unknown center_id {center_id!r} not found in centres data.")

        paper_id = str(item["paper_id"])
        if paper_id not in papers_by_id:
            raise ValueError(f"{ctx}: references unknown paper_id {paper_id!r}.")

        paper = papers_by_id[paper_id]
        if str(item["exam_id"]) != paper.exam_id:
            raise ValueError(
                f"{ctx}: exam_id {item['exam_id']!r} does not match paper {paper_id!r} ({paper.exam_id!r})."
            )
        if str(item["paper_version"]) != paper.paper_version or set_type != paper.set_type:
            raise ValueError(
                f"{ctx}: paper_version/set_type ({item['paper_version']}/{set_type}) "
                f"is inconsistent with paper {paper_id!r} ({paper.paper_version}/{paper.set_type})."
            )

        _parse_iso_timestamp(item["assigned_at"], "assigned_at", ctx)
        _parse_iso_timestamp(item.get("delivered_at"), "delivered_at", ctx)
        _parse_iso_timestamp(item.get("received_at"), "received_at", ctx)

        # Detect conflicting active assignments for the same (exam_id, center_id, set_type)
        conflict_key = (str(item["exam_id"]), center_id, set_type)
        if str(item["assignment_status"]).upper() == "ASSIGNED":
            if conflict_key in seen_assignment_keys and seen_assignment_keys[conflict_key] != paper_id:
                raise ValueError(
                    f"{ctx}: conflicting assignment for centre {center_id!r}, exam {item['exam_id']!r}, "
                    f"set {set_type}: already assigned {seen_assignment_keys[conflict_key]!r}."
                )
            seen_assignment_keys[conflict_key] = paper_id

        assignments.append(
            CenterAssignmentRecord(
                assignment_id=str(item["assignment_id"]),
                exam_id=str(item["exam_id"]),
                center_id=center_id,
                paper_id=paper_id,
                paper_version=str(item["paper_version"]),
                set_type=set_type,
                assigned_at=str(item["assigned_at"]),
                delivery_status=str(item["delivery_status"]),
                assignment_status=str(item["assignment_status"]),
                delivered_at=item.get("delivered_at"),
                received_at=item.get("received_at"),
            )
        )

    activations: list[ActivationRecord] = []
    active_by_center_session: dict[tuple[str, str, str], str] = {}
    act_required = {
        "activation_id",
        "exam_id",
        "center_id",
        "paper_id",
        "paper_version",
        "set_type",
        "activated_at",
        "activation_reason",
        "activation_status",
    }

    for idx, item in enumerate(raw_activations):
        ctx = f"activations[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be a JSON object.")
        missing = sorted(act_required - set(item.keys()))
        if missing:
            raise ValueError(f"{ctx} is missing required fields: {', '.join(missing)}.")

        set_type = str(item["set_type"]).upper()
        if set_type not in VALID_SET_TYPES:
            raise ValueError(f"{ctx}: invalid set_type {item['set_type']!r}; must be 'A' or 'B'.")

        center_id = str(item["center_id"])
        if known_center_ids is not None and center_id not in known_center_ids:
            raise ValueError(f"{ctx}: unknown center_id {center_id!r} not found in centres data.")

        paper_id = str(item["paper_id"])
        if paper_id not in papers_by_id:
            raise ValueError(f"{ctx}: references unknown paper_id {paper_id!r}.")

        paper = papers_by_id[paper_id]
        if str(item["exam_id"]) != paper.exam_id:
            raise ValueError(
                f"{ctx}: exam_id {item['exam_id']!r} does not match paper {paper_id!r} ({paper.exam_id!r})."
            )
        if str(item["paper_version"]) != paper.paper_version or set_type != paper.set_type:
            raise ValueError(
                f"{ctx}: paper_version/set_type ({item['paper_version']}/{set_type}) "
                f"is inconsistent with paper {paper_id!r} ({paper.paper_version}/{paper.set_type})."
            )

        reason = str(item["activation_reason"]).upper()
        if reason not in VALID_ACTIVATION_REASONS:
            raise ValueError(
                f"{ctx}: invalid activation_reason {item['activation_reason']!r}; "
                f"expected one of {sorted(VALID_ACTIVATION_REASONS)}."
            )

        _parse_iso_timestamp(item["activated_at"], "activated_at", ctx)

        session_id = str(item.get("exam_session_id") or paper.exam_session_id)
        act_status = str(item["activation_status"]).upper()
        # Single-active-paper validation rule per centre and examination session
        if act_status == "ACTIVE":
            key = (str(item["exam_id"]), session_id, center_id)
            if key in active_by_center_session:
                raise ValueError(
                    f"{ctx}: multiple ACTIVE paper records for centre {center_id!r}, "
                    f"exam {item['exam_id']!r}, session {session_id!r}: "
                    f"{active_by_center_session[key]!r} and {paper_id!r}."
                )
            active_by_center_session[key] = paper_id

        activations.append(
            ActivationRecord(
                activation_id=str(item["activation_id"]),
                exam_id=str(item["exam_id"]),
                center_id=center_id,
                paper_id=paper_id,
                paper_version=str(item["paper_version"]),
                set_type=set_type,
                activated_at=str(item["activated_at"]),
                activation_reason=reason,
                activation_status=act_status,
                authorization_reference=item.get("authorization_reference"),
                exam_session_id=session_id,
            )
        )

    return PaperIntegrationBundle(
        papers=papers,
        assignments=assignments,
        activations=activations,
        synthetic_test_data=bool(raw_bundle.get("synthetic_test_data", False)),
        schema_version=str(raw_bundle.get("schema_version", "1.0")),
    )


def resolve_center_paper_states(bundle: PaperIntegrationBundle) -> list[dict]:
    """Resolve lifecycle state (PREPARED, ASSIGNED, DELIVERED, ACTIVATED) per centre.

    Enforces: if Set B is ACTIVE at a centre, a late Set A delivery does not override Set B.
    """
    centers = sorted(
        {a.center_id for a in bundle.assignments} | {act.center_id for act in bundle.activations}
    )
    states: list[dict] = []

    for cid in centers:
        c_assigns = [a for a in bundle.assignments if a.center_id == cid]
        c_acts = [act for act in bundle.activations if act.center_id == cid]

        active_acts = [act for act in c_acts if act.activation_status == "ACTIVE"]
        active_act = active_acts[0] if active_acts else None

        delivered_sets = sorted(
            {
                a.set_type
                for a in c_assigns
                if a.delivery_status.upper() in ("DELIVERED", "LATE_DELIVERED")
            }
        )
        assigned_sets = sorted({a.set_type for a in c_assigns})

        # Detect late Set A arrival after Set B activation
        late_set_a_after_set_b = False
        if active_act and active_act.set_type == "B":
            set_b_time = _parse_iso_timestamp(active_act.activated_at, "activated_at", cid)
            for a in c_assigns:
                if a.set_type == "A" and a.delivered_at:
                    del_time = _parse_iso_timestamp(a.delivered_at, "delivered_at", cid)
                    if del_time and set_b_time and del_time > set_b_time:
                        late_set_a_after_set_b = True
                elif a.set_type == "A" and a.delivery_status.upper() == "LATE_DELIVERED":
                    late_set_a_after_set_b = True

        if active_act is not None:
            lifecycle_state = "ACTIVATED"
        elif delivered_sets:
            lifecycle_state = "DELIVERED"
        elif assigned_sets:
            lifecycle_state = "ASSIGNED"
        else:
            lifecycle_state = "PREPARED"

        incomplete_assignment = any(
            a.delivery_status.upper() in ("PENDING", "FAILED", "OFFLINE") for a in c_assigns
        )
        missing_activation = len(c_acts) == 0

        states.append(
            {
                "center_id": cid,
                "lifecycle_state": lifecycle_state,
                "assigned_papers": [
                    {
                        "paper_id": a.paper_id,
                        "paper_version": a.paper_version,
                        "set_type": a.set_type,
                        "delivery_status": a.delivery_status,
                    }
                    for a in c_assigns
                ],
                "active_paper": (
                    {
                        "paper_id": active_act.paper_id,
                        "paper_version": active_act.paper_version,
                        "set_type": active_act.set_type,
                        "activated_at": active_act.activated_at,
                        "activation_reason": active_act.activation_reason,
                    }
                    if active_act
                    else None
                ),
                "activation_history_count": len(c_acts),
                "late_set_a_after_set_b": late_set_a_after_set_b,
                "incomplete_assignment": incomplete_assignment,
                "missing_activation": missing_activation,
            }
        )

    return states


def analyze_set_evidence(
    matched_question_ids: list[int],
    bundle: PaperIntegrationBundle,
    leak_detected_at: str | None = None,
) -> dict:
    """Map matched question IDs to Set A / Set B paper versions, assignments, and activations."""
    deduped_qids: list[int] = []
    for qid in matched_question_ids:
        if qid is not None and qid not in deduped_qids:
            deduped_qids.append(qid)

    papers_by_id = {p.paper_id: p for p in bundle.papers}
    center_states = resolve_center_paper_states(bundle)

    # Map paper_id -> assigned centres & activated centres
    assigned_by_paper: dict[str, list[str]] = {}
    for a in bundle.assignments:
        assigned_by_paper.setdefault(a.paper_id, [])
        if a.center_id not in assigned_by_paper[a.paper_id]:
            assigned_by_paper[a.paper_id].append(a.center_id)

    activated_by_paper: dict[str, list[str]] = {}
    for act in bundle.activations:
        if act.activation_status == "ACTIVE":
            activated_by_paper.setdefault(act.paper_id, [])
            if act.center_id not in activated_by_paper[act.paper_id]:
                activated_by_paper[act.paper_id].append(act.center_id)

    question_paper_mappings: list[dict] = []
    set_a_only_qids: list[int] = []
    set_b_only_qids: list[int] = []
    both_set_qids: list[int] = []
    unmapped_paper_qids: list[int] = []
    all_matched_versions: set[str] = set()
    all_matched_sets: set[str] = set()

    for qid in deduped_qids:
        containing_papers = [p for p in bundle.papers if qid in p.question_ids]
        sets_present = sorted({p.set_type for p in containing_papers})
        versions_present = sorted({p.paper_version for p in containing_papers})
        paper_ids_present = [p.paper_id for p in containing_papers]

        assigned_centers = sorted(
            {cid for pid in paper_ids_present for cid in assigned_by_paper.get(pid, [])}
        )
        activated_centers = sorted(
            {cid for pid in paper_ids_present for cid in activated_by_paper.get(pid, [])}
        )

        if not containing_papers:
            set_scope = "NONE"
            unmapped_paper_qids.append(qid)
        elif sets_present == ["A"]:
            set_scope = "SET_A_ONLY"
            set_a_only_qids.append(qid)
        elif sets_present == ["B"]:
            set_scope = "SET_B_ONLY"
            set_b_only_qids.append(qid)
        else:
            set_scope = "BOTH_SETS"
            both_set_qids.append(qid)

        all_matched_versions.update(versions_present)
        all_matched_sets.update(sets_present)

        question_paper_mappings.append(
            {
                "question_id": qid,
                "set_scope": set_scope,
                "sets_present": sets_present,
                "paper_ids": paper_ids_present,
                "paper_versions": versions_present,
                "assigned_centers": assigned_centers,
                "activated_centers": activated_centers,
                "is_set_ambiguous": set_scope == "BOTH_SETS",
            }
        )

    # Classify Set A / Set B leak category responsibly
    total_mapped = len(deduped_qids) - len(unmapped_paper_qids)
    if total_mapped == 0:
        classification = "INSUFFICIENT_SET_EVIDENCE"
        if deduped_qids:
            explanation = (
                f"Matched question(s) {deduped_qids} exist in the original question bank "
                "but do not appear in any known generated Set A or Set B paper version."
            )
        else:
            explanation = "No matched questions available for Set A / Set B classification."
    elif set_a_only_qids and set_b_only_qids:
        classification = "BOTH_SET_MATCH"
        explanation = (
            f"Leaked content contains both Set A-only questions ({set_a_only_qids}) "
            f"and Set B-only questions ({set_b_only_qids})."
        )
    elif not set_a_only_qids and not set_b_only_qids and both_set_qids:
        if len(both_set_qids) == 1:
            classification = "INSUFFICIENT_SET_EVIDENCE"
            explanation = (
                f"Only 1 question matched ({both_set_qids[0]}), and it appears in both Set A and Set B; "
                "cannot distinguish the source set."
            )
        else:
            classification = "BOTH_SET_MATCH"
            explanation = (
                f"All matched questions ({both_set_qids}) appear in both Set A and Set B; "
                "evidence cannot distinguish between the two sets."
            )
    elif len(all_matched_versions) > 1 and (
        (set_a_only_qids and not set_b_only_qids) or (set_b_only_qids and not set_a_only_qids)
    ):
        # Multiple distinct paper versions detected within the matched set
        classification = "MULTIPLE_PAPER_VERSION_MATCH"
        explanation = (
            f"Matched questions span multiple paper versions ({sorted(all_matched_versions)}) "
            f"within Set {', '.join(sorted(all_matched_sets))}."
        )
    elif set_a_only_qids:
        classification = "SET_A_MATCH"
        explanation = (
            f"{len(set_a_only_qids)} Set A-only question(s) matched ({set_a_only_qids}); "
            f"shared A/B questions: {both_set_qids}."
        )
    else:
        classification = "SET_B_MATCH"
        explanation = (
            f"{len(set_b_only_qids)} Set B-only question(s) matched ({set_b_only_qids}); "
            f"shared A/B questions: {both_set_qids}."
        )

    # Check Set B pre-activation context carefully (never assume pre-activation without history)
    set_b_active_centers = [
        cs["center_id"]
        for cs in center_states
        if cs["active_paper"] and cs["active_paper"]["set_type"] == "B"
    ]
    missing_activation_centers = [
        cs["center_id"] for cs in center_states if cs["missing_activation"]
    ]
    incomplete_assignment_centers = [
        cs["center_id"] for cs in center_states if cs["incomplete_assignment"]
    ]
    late_set_a_centers = [
        cs["center_id"] for cs in center_states if cs["late_set_a_after_set_b"]
    ]

    set_b_context_note = ""
    if set_b_only_qids:
        if missing_activation_centers and not set_b_active_centers:
            set_b_context_note = (
                "Set B questions matched, but activation records are incomplete/missing for "
                f"centres {missing_activation_centers}; cannot conclude a pre-activation leak."
            )
        elif not set_b_active_centers and not missing_activation_centers:
            set_b_context_note = (
                "Set B questions matched while activation history shows Set B was NOT activated "
                "at any centre (consistent with a potential pre-activation Set B leak, pending audit verification)."
            )
        elif set_b_active_centers:
            if leak_detected_at:
                leak_dt = _parse_iso_timestamp(leak_detected_at, "leak_detected_at", "investigation")
                earliest_act = min(
                    _parse_iso_timestamp(act.activated_at, "activated_at", act.center_id)
                    for act in bundle.activations
                    if act.set_type == "B" and act.activation_status == "ACTIVE"
                )
                if leak_dt and earliest_act and leak_dt < earliest_act:
                    set_b_context_note = (
                        f"Leak timestamp ({leak_detected_at}) precedes earliest Set B activation "
                        f"({earliest_act.isoformat()}); indicates possible pre-activation Set B exposure."
                    )
                else:
                    set_b_context_note = (
                        f"Set B was legitimately activated at centre(s) {set_b_active_centers} "
                        "(e.g., fallback after Set A failure); match alone does not prove a pre-activation leak."
                    )
            else:
                set_b_context_note = (
                    f"Set B was activated at centre(s) {set_b_active_centers}; "
                    "without a leak timestamp preceding activation, this does not prove a pre-activation leak."
                )

    return {
        "classification": classification,
        "explanation": explanation,
        "question_paper_mappings": question_paper_mappings,
        "set_a_only_question_ids": set_a_only_qids,
        "set_b_only_question_ids": set_b_only_qids,
        "both_set_question_ids": both_set_qids,
        "unmapped_paper_question_ids": unmapped_paper_qids,
        "matched_paper_versions": sorted(all_matched_versions),
        "center_states": center_states,
        "set_b_active_centers": set_b_active_centers,
        "missing_activation_centers": missing_activation_centers,
        "incomplete_assignment_centers": incomplete_assignment_centers,
        "late_set_a_centers": late_set_a_centers,
        "set_b_context_note": set_b_context_note,
        "synthetic_test_data": bundle.synthetic_test_data,
    }


def load_bundle_from_file(
    path: Path,
    known_question_ids: set[int] | None = None,
    known_center_ids: set[str] | None = None,
) -> PaperIntegrationBundle:
    """Load and validate a Set A / Set B integration bundle from a JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return validate_and_load_bundle(
        raw,
        known_question_ids=known_question_ids,
        known_center_ids=known_center_ids,
    )
