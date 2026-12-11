"""Models for Ghost Paper Module 8: Leak Investigation & Forensic Analysis."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class MatchType(str, Enum):
    EXACT = "EXACT"
    EDITED_WORDING = "EDITED_WORDING"
    SEMANTIC_APPROXIMATE = "SEMANTIC_APPROXIMATE"
    UNMATCHED = "UNMATCHED"


class ForensicStatus(str, Enum):
    INCONCLUSIVE = "INCONCLUSIVE"
    INVESTIGATION_REQUIRED = "INVESTIGATION_REQUIRED"
    STRONG_MATCH = "STRONG_MATCH"


@dataclass(frozen=True)
class LeakEvidenceRecord:
    """Immutable uploaded leak evidence with SHA-256 fingerprint and Ed25519 signature."""

    evidence_id: str
    filename: str
    source_description: str
    uploaded_by: str
    uploaded_at_iso: str
    raw_bytes: bytes
    sha256_digest: str
    signing_key_id: str
    signature_b64: str


@dataclass(frozen=True)
class QuestionMatch:
    """Forensic match result for a single leaked question item."""

    leak_index: int
    matched_question_id: Optional[str]
    match_type: MatchType
    text_similarity: float
    semantic_similarity: float
    setter_id: Optional[str]
    explanation: str


@dataclass(frozen=True)
class CandidatePaperAttribution:
    """Overlap attribution for a candidate source paper (up to 3 candidates)."""

    paper_id: str
    centre_id: str
    matched_question_ids: Tuple[str, ...]
    exact_count: int
    approximate_count: int
    estimated_contribution_ratio: float
    overlap_score: float
    explanation: str


@dataclass(frozen=True)
class ForensicReport:
    """Structured forensic investigation report (12 required sections)."""

    evidence_id: str
    evidence_sha256: str
    investigated_at_iso: str
    investigator_id: str
    algorithm_version: str
    total_questions_detected: int
    exact_matches: Tuple[QuestionMatch, ...]
    approximate_matches: Tuple[QuestionMatch, ...]
    unmatched_questions: Tuple[QuestionMatch, ...]
    candidate_source_papers: Tuple[CandidatePaperAttribution, ...]
    evidence_integrity_verified: bool
    limitations_and_alternatives: str
    final_status: ForensicStatus
    overall_explanation: str
