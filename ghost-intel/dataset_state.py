from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any

from paper_integration import validate_and_load_bundle
from universal_input import (
    adapt_centers_data,
    adapt_evidence_bundle,
    adapt_paper_integration_data,
    adapt_questions_data,
    inspect_uploaded_file,
    parse_csv_records,
    parse_xlsx_records,
)


@dataclass
class DatasetState:
    """Single authoritative state for the active GHOST INTEL reference dataset."""

    source_mode: str  # EMPTY | LOCAL_DEMO_DEFAULT | USER_UPLOADED
    header_status: str  # NO DATASET | DEMO DATA | INVALID DATASET | READY
    readiness: str  # Awaiting reference dataset | Incomplete reference dataset | Needs confirmation | Invalid | Ready with warnings | Ready
    can_investigate: bool
    files_loaded: int
    total_files: int = 4

    questions: list[dict] | None = None
    centers: dict[str, list[Any]] | None = None
    paper_bundle: Any = None
    evidence_bundle: dict | None = None

    exam_ids: list[str] = field(default_factory=list)
    session_ids: list[str] = field(default_factory=list)

    questions_count: int = 0
    centers_count: int = 0
    paper_versions: int = 0
    assignments_count: int = 0
    activations_count: int = 0
    evidence_records_count: int = 0

    questions_sha256: str = "none"
    centers_sha256: str = "none"
    papers_sha256: str = "none"
    evidence_sha256: str = "none"
    dataset_fingerprint: str = "EMPTY"

    file_sources: dict[str, str] = field(default_factory=dict)
    file_sizes: dict[str, int] = field(default_factory=dict)
    validation_errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    mapping_preview_rows: list[dict[str, str]] = field(default_factory=list)
    ambiguous_prompts: list[dict[str, str]] = field(default_factory=list)
    capability_notes: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "source_mode": self.source_mode,
            "header_status": self.header_status,
            "readiness": self.readiness,
            "files_loaded": self.files_loaded,
            "questions_count": self.questions_count,
            "centers_count": self.centers_count,
            "paper_versions": self.paper_versions,
            "assignments_count": self.assignments_count,
            "activations_count": self.activations_count,
            "evidence_records_count": self.evidence_records_count,
            "exam_ids": self.exam_ids,
            "session_ids": self.session_ids,
            "questions_sha256": self.questions_sha256,
            "centers_sha256": self.centers_sha256,
            "papers_sha256": self.papers_sha256,
            "evidence_sha256": self.evidence_sha256,
            "dataset_fingerprint": self.dataset_fingerprint,
            "validation_status": "VALID" if not self.validation_errors and self.can_investigate else "INVALID",
            "error_count": len(self.validation_errors),
        }


def _read_uploaded_bytes(uploaded_file) -> tuple[str, bytes] | None:
    if uploaded_file is None:
        return None
    if isinstance(uploaded_file, tuple) and len(uploaded_file) == 2:
        return Path(str(uploaded_file[0])).name, bytes(uploaded_file[1])
    return Path(uploaded_file.name).name, uploaded_file.getvalue()


def _parse_raw_bytes(name: str, raw: bytes, label: str, allow_tabular: bool):
    insp = inspect_uploaded_file(name, raw)
    if insp.errors:
        return None, insp.errors[0], insp
    try:
        if allow_tabular and (insp.extension == ".csv" or insp.detected_type == "CSV"):
            return parse_csv_records(raw), None, insp
        if allow_tabular and (insp.extension == ".xlsx" or insp.detected_type == "XLSX"):
            return parse_xlsx_records(raw), None, insp
        return json.loads(raw.decode("utf-8-sig")), None, insp
    except Exception as exc:
        return None, f"Invalid {label} ({name}): {exc}", insp


def resolve_dataset_state(
    uploaded_questions,
    uploaded_centers,
    uploaded_papers,
    uploaded_evidence,
    base_dir: Path,
    use_local_demo: bool = False,
    confirm_medium: bool = False,
    validate_questions_fn=None,
    validate_centers_fn=None,
    validate_evidence_fn=None,
) -> DatasetState:
    """Resolve the single authoritative dataset state without silent demo leakage."""
    up_q = _read_uploaded_bytes(uploaded_questions)
    up_c = _read_uploaded_bytes(uploaded_centers)
    up_p = _read_uploaded_bytes(uploaded_papers)
    up_e = _read_uploaded_bytes(uploaded_evidence)

    any_uploaded = any(x is not None for x in (up_q, up_c, up_p, up_e))

    if not any_uploaded and not use_local_demo:
        return DatasetState(
            source_mode="EMPTY",
            header_status="NO DATASET",
            readiness="Awaiting reference dataset",
            can_investigate=False,
            files_loaded=0,
            file_sources={"questions": "Not uploaded", "centers": "Not uploaded", "papers": "Not uploaded", "evidence": "Not uploaded"},
            file_sizes={"questions": 0, "centers": 0, "papers": 0, "evidence": 0},
            capability_notes=["Upload Questions and Centres reference files (or select USE LOCAL DEMONSTRATION DATASET) to begin."],
        )

    source_mode = "LOCAL_DEMO_DEFAULT" if (use_local_demo and not any_uploaded) else "USER_UPLOADED"

    def _select_slot(uploaded_pair, demo_filename: str | None) -> tuple[str, bytes, bool] | None:
        if uploaded_pair is not None:
            return uploaded_pair[0], uploaded_pair[1], True
        if use_local_demo and demo_filename:
            demo_path = base_dir / demo_filename
            if demo_path.exists():
                return f"{demo_filename} (demo)", demo_path.read_bytes(), False
        return None

    slot_q = _select_slot(up_q, "questions.json")
    slot_c = _select_slot(up_c, "centers.json")
    slot_p = _select_slot(up_p, "synthetic_paper_records.json")
    slot_e = _select_slot(up_e, None)

    validation_errors: list[str] = []
    warnings: list[str] = []
    mapping_preview_rows: list[dict[str, str]] = []
    ambiguous_prompts: list[dict[str, str]] = []
    capability_notes: list[str] = []

    file_sources = {
        "questions": slot_q[0] if slot_q else "Not uploaded",
        "centers": slot_c[0] if slot_c else "Not uploaded",
        "papers": slot_p[0] if slot_p else "Not uploaded",
        "evidence": slot_e[0] if slot_e else "Not uploaded",
    }
    file_sizes = {
        "questions": len(slot_q[1]) if slot_q else 0,
        "centers": len(slot_c[1]) if slot_c else 0,
        "papers": len(slot_p[1]) if slot_p else 0,
        "evidence": len(slot_e[1]) if slot_e else 0,
    }
    q_sha = hashlib.sha256(slot_q[1]).hexdigest()[:16] if slot_q else "none"
    c_sha = hashlib.sha256(slot_c[1]).hexdigest()[:16] if slot_c else "none"
    p_sha = hashlib.sha256(slot_p[1]).hexdigest()[:16] if slot_p else "none"
    e_sha = hashlib.sha256(slot_e[1]).hexdigest()[:16] if slot_e else "none"

    files_loaded = 0

    # 1. Questions
    questions = None
    if slot_q is not None:
        raw_q, q_err, q_insp = _parse_raw_bytes(slot_q[0], slot_q[1], "Questions Data", allow_tabular=True)
        if q_insp and q_insp.warnings:
            warnings.extend(f"{slot_q[0]}: {w}" for w in q_insp.warnings)
        if q_err:
            validation_errors.append(q_err)
        else:
            q_adapt = adapt_questions_data(raw_q, source_name=slot_q[0], confirm_medium=confirm_medium)
            warnings.extend(q_adapt.warnings)
            for m in q_adapt.mappings:
                mapping_preview_rows.append({"Dataset": "Questions", "Original Field": m.original_field, "Canonical Field": m.canonical_field, "Type": m.detected_type, "Confidence": m.confidence, "Decision": m.action})
            ambiguous_prompts.extend(q_adapt.ambiguous_suggestions)
            if q_adapt.errors:
                for er in q_adapt.errors:
                    validation_errors.append(f"[{er.category}] {er.file} ({er.record}, field '{er.field}'): {er.reason} Action: {er.suggested_action}")
            elif q_adapt.normalized_data is not None:
                err_msg = validate_questions_fn(q_adapt.normalized_data) if validate_questions_fn else None
                if err_msg:
                    validation_errors.append(f"Questions schema error: {err_msg}")
                else:
                    questions = q_adapt.normalized_data
                    files_loaded += 1

    known_qids = {q["id"] for q in questions} if isinstance(questions, list) else set()

    # 2. Centres
    centers = None
    if slot_c is not None:
        raw_c, c_err, c_insp = _parse_raw_bytes(slot_c[0], slot_c[1], "Centres Data", allow_tabular=True)
        if c_insp and c_insp.warnings:
            warnings.extend(f"{slot_c[0]}: {w}" for w in c_insp.warnings)
        if c_err:
            validation_errors.append(c_err)
        else:
            c_adapt = adapt_centers_data(raw_c, source_name=slot_c[0], known_question_ids=known_qids or None)
            warnings.extend(c_adapt.warnings)
            for m in c_adapt.mappings:
                mapping_preview_rows.append({"Dataset": "Centres", "Original Field": m.original_field, "Canonical Field": m.canonical_field, "Type": m.detected_type, "Confidence": m.confidence, "Decision": m.action})
            if c_adapt.errors:
                for er in c_adapt.errors:
                    validation_errors.append(f"[{er.category}] {er.file} ({er.record}, field '{er.field}'): {er.reason} Action: {er.suggested_action}")
            elif c_adapt.normalized_data is not None:
                err_msg = validate_centers_fn(c_adapt.normalized_data) if validate_centers_fn else None
                if err_msg:
                    validation_errors.append(f"Centres schema error: {err_msg}")
                else:
                    centers = c_adapt.normalized_data
                    files_loaded += 1

    known_cids = set(centers.keys()) if isinstance(centers, dict) else set()

    # 3. Paper Integration
    paper_bundle = None
    if slot_p is not None:
        raw_p, p_err, p_insp = _parse_raw_bytes(slot_p[0], slot_p[1], "Paper Integration JSON", allow_tabular=False)
        if p_insp and p_insp.warnings:
            warnings.extend(f"{slot_p[0]}: {w}" for w in p_insp.warnings)
        if p_err:
            validation_errors.append(p_err)
        else:
            p_adapt = adapt_paper_integration_data(raw_p, source_name=slot_p[0])
            warnings.extend(p_adapt.warnings)
            for m in p_adapt.mappings:
                mapping_preview_rows.append({"Dataset": "Paper Integration", "Original Field": m.original_field, "Canonical Field": m.canonical_field, "Type": m.detected_type, "Confidence": m.confidence, "Decision": m.action})
            if p_adapt.errors:
                for er in p_adapt.errors:
                    validation_errors.append(f"[{er.category}] {er.file} ({er.record}, field '{er.field}'): {er.reason} Action: {er.suggested_action}")
            elif p_adapt.normalized_data is not None:
                if questions is None or centers is None:
                    validation_errors.append("Paper Integration requires valid Questions Data and Examination Centres to verify references.")
                else:
                    try:
                        paper_bundle = validate_and_load_bundle(
                            p_adapt.normalized_data,
                            known_question_ids=known_qids,
                            known_center_ids=known_cids,
                        )
                        files_loaded += 1
                    except ValueError as exc:
                        validation_errors.append(f"Paper Integration error: {exc}")

    # 4. Evidence Bundle
    evidence_bundle = None
    ev_count = 0
    if slot_e is not None:
        raw_e, e_err, e_insp = _parse_raw_bytes(slot_e[0], slot_e[1], "Evidence Bundle JSON", allow_tabular=False)
        if e_insp and e_insp.warnings:
            warnings.extend(f"{slot_e[0]}: {w}" for w in e_insp.warnings)
        if e_err:
            validation_errors.append(e_err)
        else:
            e_adapt = adapt_evidence_bundle(raw_e, source_name=slot_e[0])
            warnings.extend(e_adapt.warnings)
            for m in e_adapt.mappings:
                mapping_preview_rows.append({"Dataset": "Evidence Bundle", "Original Field": m.original_field, "Canonical Field": m.canonical_field, "Type": m.detected_type, "Confidence": m.confidence, "Decision": m.action})
            if e_adapt.errors:
                for er in e_adapt.errors:
                    validation_errors.append(f"[{er.category}] {er.file} ({er.record}, field '{er.field}'): {er.reason} Action: {er.suggested_action}")
            elif e_adapt.normalized_data is not None:
                err_msg = validate_evidence_fn(e_adapt.normalized_data) if validate_evidence_fn else None
                if err_msg:
                    validation_errors.append(f"Evidence Bundle error: {err_msg}")
                else:
                    evidence_bundle = e_adapt.normalized_data
                    ev_count = e_adapt.record_count
                    files_loaded += 1

    if ambiguous_prompts and not confirm_medium:
        validation_errors.append("Confirmation required for medium-confidence field mappings.")

    if questions is None:
        capability_notes.append("Questions Data missing: question matching cannot run.")
    if centers is None:
        capability_notes.append("Examination Centres missing: centre attribution cannot run.")
    if paper_bundle is None:
        capability_notes.append("Paper Integration absent: Set A / Set B attribution will be unavailable.")
    if evidence_bundle is None:
        capability_notes.append("Evidence Bundle absent: cryptographic signature, watermark, and audit verification will be unavailable (corroboration cannot be established).")

    exam_ids = sorted({p.exam_id for p in paper_bundle.papers}) if paper_bundle else []
    session_ids = sorted({p.exam_session_id for p in paper_bundle.papers}) if paper_bundle else []

    missing_required = questions is None or centers is None
    can_investigate = (not validation_errors) and (not missing_required)

    if validation_errors and not ambiguous_prompts:
        readiness = "Invalid"
        header_status = "INVALID DATASET"
    elif ambiguous_prompts and not confirm_medium:
        readiness = "Needs confirmation"
        header_status = "NEEDS CONFIRMATION"
    elif missing_required:
        readiness = "Incomplete reference dataset"
        header_status = "INCOMPLETE DATASET"
    elif warnings or paper_bundle is None or evidence_bundle is None:
        readiness = "Ready with warnings"
        header_status = "DEMO DATA" if source_mode == "LOCAL_DEMO_DEFAULT" else "READY"
    else:
        readiness = "Ready"
        header_status = "DEMO DATA" if source_mode == "LOCAL_DEMO_DEFAULT" else "READY"

    fp_raw = f"{source_mode}|{q_sha}|{c_sha}|{p_sha}|{e_sha}"
    fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:16]

    return DatasetState(
        source_mode=source_mode,
        header_status=header_status,
        readiness=readiness,
        can_investigate=can_investigate,
        files_loaded=files_loaded,
        questions=questions,
        centers=centers,
        paper_bundle=paper_bundle,
        evidence_bundle=evidence_bundle,
        exam_ids=exam_ids,
        session_ids=session_ids,
        questions_count=len(questions) if isinstance(questions, list) else 0,
        centers_count=len(known_cids),
        paper_versions=len(paper_bundle.papers) if paper_bundle else 0,
        assignments_count=len(paper_bundle.assignments) if paper_bundle else 0,
        activations_count=len(paper_bundle.activations) if paper_bundle else 0,
        evidence_records_count=ev_count,
        questions_sha256=q_sha,
        centers_sha256=c_sha,
        papers_sha256=p_sha,
        evidence_sha256=e_sha,
        dataset_fingerprint=fingerprint,
        file_sources=file_sources,
        file_sizes=file_sizes,
        validation_errors=validation_errors,
        warnings=warnings,
        mapping_preview_rows=mapping_preview_rows,
        ambiguous_prompts=ambiguous_prompts,
        capability_notes=capability_notes,
    )
