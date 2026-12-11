"""Models and strict numerical constraint validation for Ghost Paper Module 7."""

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple


REQUIRED_POOL_QUESTIONS = 3000
REQUIRED_TOPICS = 10
REQUIRED_QUESTIONS_PER_TOPIC = 300
REQUIRED_SETTERS = 40
REQUIRED_QUESTIONS_PER_SETTER = 75
REQUIRED_CENTRES = 500
REQUIRED_PAPER_QUESTIONS = 90
REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER = 9
MAX_QUESTIONS_PER_SETTER_IN_PAPER = 6
MAX_EXPECTED_SCORE_GAP_MARKS = 0.5


class PaperGenerationError(Exception):
    """Raised when question-bank constraints, fairness, binding, or approval locks fail."""


@dataclass(frozen=True)
class QuestionMetadata:
    """Metadata-only view of a question (never contains plaintext or decryption keys)."""

    question_id: str
    topic_id: str
    setter_id: str
    difficulty_label: str  # "EASY", "MEDIUM", "HARD"
    calibrated_p_value: Optional[float] = None  # Pilot expected score in [0.0, 1.0] per 1-mark item


@dataclass(frozen=True)
class GeneratedPaper:
    """Validated, metadata-only paper composition for a single centre and version."""

    paper_id: str
    centre_id: str
    paper_type: str  # "PAPER_A" or "PAPER_B"
    version: str
    question_ids: Tuple[str, ...]
    topic_counts: Dict[str, int]
    setter_counts: Dict[str, int]
    difficulty_counts: Dict[str, int]
    expected_score: Optional[float]
    fingerprint_sha256: str
    algorithm_version: str
    approved: bool = False


def validate_question_pool(pool: Sequence[QuestionMetadata]) -> None:
    """Validate 3,000 questions, 10 topics x 300, and 40 setters x 75."""
    if len(pool) != REQUIRED_POOL_QUESTIONS:
        raise PaperGenerationError(
            f"Question pool must contain exactly {REQUIRED_POOL_QUESTIONS} questions, got {len(pool)}"
        )

    seen_ids: set[str] = set()
    topic_counts: Dict[str, int] = {}
    setter_counts: Dict[str, int] = {}

    for q in pool:
        if not q.question_id or q.question_id in seen_ids:
            raise PaperGenerationError(f"Duplicate or empty question_id in pool: {q.question_id}")
        if q.difficulty_label not in ("EASY", "MEDIUM", "HARD"):
            raise PaperGenerationError(f"Invalid difficulty_label '{q.difficulty_label}' for {q.question_id}")
        if q.calibrated_p_value is not None and not (0.0 <= q.calibrated_p_value <= 1.0):
            raise PaperGenerationError(f"Invalid calibrated_p_value for {q.question_id}")
        seen_ids.add(q.question_id)
        topic_counts[q.topic_id] = topic_counts.get(q.topic_id, 0) + 1
        setter_counts[q.setter_id] = setter_counts.get(q.setter_id, 0) + 1

    if len(topic_counts) != REQUIRED_TOPICS or any(c != REQUIRED_QUESTIONS_PER_TOPIC for c in topic_counts.values()):
        raise PaperGenerationError(
            f"Pool must have {REQUIRED_TOPICS} topics with {REQUIRED_QUESTIONS_PER_TOPIC} questions each"
        )
    if len(setter_counts) != REQUIRED_SETTERS or any(c != REQUIRED_QUESTIONS_PER_SETTER for c in setter_counts.values()):
        raise PaperGenerationError(
            f"Pool must have {REQUIRED_SETTERS} setters with {REQUIRED_QUESTIONS_PER_SETTER} questions each"
        )


def validate_paper_constraints(
    selected: Sequence[QuestionMetadata],
    expected_topics: Optional[FrozenSet[str]] = None,
) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, int]]:
    """Verify 90 unique questions, 9 per topic, and <= 6 per setter."""
    if len(selected) != REQUIRED_PAPER_QUESTIONS:
        raise PaperGenerationError(f"Paper must have exactly {REQUIRED_PAPER_QUESTIONS} questions, got {len(selected)}")

    ids = [q.question_id for q in selected]
    if len(set(ids)) != REQUIRED_PAPER_QUESTIONS:
        raise PaperGenerationError("Duplicate question_id detected within paper")

    topic_counts: Dict[str, int] = {}
    setter_counts: Dict[str, int] = {}
    diff_counts: Dict[str, int] = {"EASY": 0, "MEDIUM": 0, "HARD": 0}

    for q in selected:
        topic_counts[q.topic_id] = topic_counts.get(q.topic_id, 0) + 1
        setter_counts[q.setter_id] = setter_counts.get(q.setter_id, 0) + 1
        diff_counts[q.difficulty_label] = diff_counts.get(q.difficulty_label, 0) + 1

    if len(topic_counts) != REQUIRED_TOPICS or any(
        c != REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER for c in topic_counts.values()
    ):
        raise PaperGenerationError(
            f"Every topic must contribute exactly {REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER} questions"
        )
    if expected_topics is not None and set(topic_counts.keys()) != expected_topics:
        raise PaperGenerationError("Paper topics do not match expected topic set")

    if any(c > MAX_QUESTIONS_PER_SETTER_IN_PAPER for c in setter_counts.values()):
        raise PaperGenerationError(
            f"No setter may contribute more than {MAX_QUESTIONS_PER_SETTER_IN_PAPER} questions"
        )

    return topic_counts, setter_counts, diff_counts
