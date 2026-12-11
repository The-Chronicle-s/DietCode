"""Ghost Paper Module 7: Unique Paper Generation & Examination Fairness."""

from .models import (
    MAX_EXPECTED_SCORE_GAP_MARKS,
    MAX_QUESTIONS_PER_SETTER_IN_PAPER,
    REQUIRED_CENTRES,
    REQUIRED_PAPER_QUESTIONS,
    REQUIRED_POOL_QUESTIONS,
    REQUIRED_QUESTIONS_PER_SETTER,
    REQUIRED_QUESTIONS_PER_TOPIC,
    REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER,
    REQUIRED_SETTERS,
    REQUIRED_TOPICS,
    GeneratedPaper,
    PaperGenerationError,
    QuestionMetadata,
    validate_paper_constraints,
    validate_question_pool,
)
from .selector import FairnessEvaluator, FairnessReport, PaperSelectionEngine
from .service import GenerationAuditRecord, PaperGenerationService

__all__ = [
    "FairnessEvaluator",
    "FairnessReport",
    "GeneratedPaper",
    "GenerationAuditRecord",
    "MAX_EXPECTED_SCORE_GAP_MARKS",
    "MAX_QUESTIONS_PER_SETTER_IN_PAPER",
    "PaperGenerationError",
    "PaperGenerationService",
    "PaperSelectionEngine",
    "QuestionMetadata",
    "REQUIRED_CENTRES",
    "REQUIRED_PAPER_QUESTIONS",
    "REQUIRED_POOL_QUESTIONS",
    "REQUIRED_QUESTIONS_PER_SETTER",
    "REQUIRED_QUESTIONS_PER_TOPIC",
    "REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER",
    "REQUIRED_SETTERS",
    "REQUIRED_TOPICS",
    "validate_paper_constraints",
    "validate_question_pool",
]
