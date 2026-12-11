"""CSPRNG metadata-only paper selection and statistical fairness evaluation."""

import hashlib
import secrets
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .models import (
    MAX_EXPECTED_SCORE_GAP_MARKS,
    MAX_QUESTIONS_PER_SETTER_IN_PAPER,
    REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER,
    GeneratedPaper,
    PaperGenerationError,
    QuestionMetadata,
    validate_paper_constraints,
    validate_question_pool,
)


@dataclass(frozen=True)
class FairnessReport:
    """Statistical fairness evaluation across a batch of generated papers."""

    paper_count: int
    calibration_verified: bool
    min_expected_score: Optional[float]
    max_expected_score: Optional[float]
    expected_score_gap: Optional[float]
    within_threshold: bool
    outlier_paper_ids: Tuple[str, ...]
    status_note: str


class FairnessEvaluator:
    """Evaluates difficulty balance and expected-score gaps using calibrated item p-values."""

    def __init__(self, max_gap_marks: float = MAX_EXPECTED_SCORE_GAP_MARKS) -> None:
        self.max_gap_marks = max_gap_marks

    def evaluate_paper_expected_score(self, selected: Sequence[QuestionMetadata]) -> Optional[float]:
        if any(q.calibrated_p_value is None for q in selected):
            return None
        return round(sum(float(q.calibrated_p_value) for q in selected), 4)

    def evaluate_batch(self, papers: Sequence[GeneratedPaper]) -> FairnessReport:
        if not papers:
            return FairnessReport(
                paper_count=0,
                calibration_verified=False,
                min_expected_score=None,
                max_expected_score=None,
                expected_score_gap=None,
                within_threshold=False,
                outlier_paper_ids=(),
                status_note="UNVERIFIED: No papers provided",
            )

        if any(p.expected_score is None for p in papers):
            return FairnessReport(
                paper_count=len(papers),
                calibration_verified=False,
                min_expected_score=None,
                max_expected_score=None,
                expected_score_gap=None,
                within_threshold=False,
                outlier_paper_ids=tuple(p.paper_id for p in papers if p.expected_score is None),
                status_note="UNVERIFIED: Calibrated pilot item difficulty data unavailable; difficulty labels alone do not prove fairness.",
            )

        scores = [float(p.expected_score) for p in papers if p.expected_score is not None]
        min_s = min(scores)
        max_s = max(scores)
        gap = round(max_s - min_s, 4)
        mean_s = sum(scores) / len(scores)
        half_tol = self.max_gap_marks / 2.0
        outliers = tuple(
            p.paper_id
            for p in papers
            if p.expected_score is not None and abs(p.expected_score - mean_s) > half_tol
        )
        within = gap <= self.max_gap_marks
        return FairnessReport(
            paper_count=len(papers),
            calibration_verified=True,
            min_expected_score=min_s,
            max_expected_score=max_s,
            expected_score_gap=gap,
            within_threshold=within,
            outlier_paper_ids=outliers,
            status_note=(
                f"VERIFIED: Expected-score gap {gap:.4f} <= {self.max_gap_marks:.2f} marks"
                if within
                else f"FLAGGED: Expected-score gap {gap:.4f} exceeds {self.max_gap_marks:.2f} marks"
            ),
        )


class PaperSelectionEngine:
    """Metadata-only CSPRNG selection engine (never accesses question plaintext)."""

    ALGORITHM_VERSION = "gp-selector-csprng-v1"

    def __init__(self, fairness_evaluator: Optional[FairnessEvaluator] = None) -> None:
        self._rng = secrets.SystemRandom()
        self._fairness = fairness_evaluator or FairnessEvaluator()

    @staticmethod
    def compute_fingerprint(
        paper_id: str,
        centre_id: str,
        paper_type: str,
        version: str,
        question_ids: Sequence[str],
    ) -> str:
        canonical = f"{paper_id}|{centre_id}|{paper_type}|{version}|{','.join(question_ids)}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _select_one_candidate(
        self,
        by_topic_and_diff: Dict[str, Dict[str, List[QuestionMetadata]]],
        topics: Sequence[str],
    ) -> Optional[List[QuestionMetadata]]:
        selected: List[QuestionMetadata] = []
        setter_counts: Dict[str, int] = defaultdict(int)

        for topic in topics:
            strata = by_topic_and_diff[topic]
            # Balanced 3 EASY + 3 MEDIUM + 3 HARD per topic (9 total) when available
            if all(len(strata[d]) >= 3 for d in ("EASY", "MEDIUM", "HARD")):
                targets = [("EASY", 3), ("MEDIUM", 3), ("HARD", 3)]
            else:
                all_topic_q = strata["EASY"] + strata["MEDIUM"] + strata["HARD"]
                targets = [("ALL", REQUIRED_QUESTIONS_PER_TOPIC_IN_PAPER)]
                strata = {"ALL": all_topic_q}

            for label, needed in targets:
                candidates = list(strata[label])
                self._rng.shuffle(candidates)
                picked = 0
                for q in candidates:
                    if setter_counts[q.setter_id] < MAX_QUESTIONS_PER_SETTER_IN_PAPER:
                        selected.append(q)
                        setter_counts[q.setter_id] += 1
                        picked += 1
                        if picked == needed:
                            break
                if picked < needed:
                    return None
        return selected

    def generate_for_centres(
        self,
        pool: Sequence[QuestionMetadata],
        centre_ids: Sequence[str],
        paper_type: str = "PAPER_A",
        version: str = "v1",
        max_attempts_per_centre: int = 200,
    ) -> Tuple[List[GeneratedPaper], FairnessReport]:
        validate_question_pool(pool)
        if len(set(centre_ids)) != len(centre_ids) or not centre_ids:
            raise PaperGenerationError("Centre IDs must be non-empty and unique")

        by_topic_and_diff: Dict[str, Dict[str, List[QuestionMetadata]]] = defaultdict(
            lambda: {"EASY": [], "MEDIUM": [], "HARD": []}
        )
        for q in pool:
            by_topic_and_diff[q.topic_id][q.difficulty_label].append(q)

        topics = sorted(by_topic_and_diff.keys())
        expected_topics = frozenset(topics)

        # Compute calibrated pool target expected score (90 * mean_p) if calibrated
        has_cal = all(q.calibrated_p_value is not None for q in pool)
        target_score = (
            (sum(float(q.calibrated_p_value) for q in pool) / len(pool)) * 90.0
            if has_cal
            else None
        )
        half_tol = self._fairness.max_gap_marks / 2.0

        seen_compositions: Set[Tuple[str, ...]] = set()
        papers: List[GeneratedPaper] = []

        for idx, centre_id in enumerate(centre_ids, start=1):
            paper_id = f"{paper_type}-{centre_id}-{version}"
            accepted: Optional[GeneratedPaper] = None

            for _ in range(max_attempts_per_centre):
                candidate = self._select_one_candidate(by_topic_and_diff, topics)
                if candidate is None:
                    continue
                topic_c, setter_c, diff_c = validate_paper_constraints(candidate, expected_topics)
                canonical_ids = tuple(sorted(q.question_id for q in candidate))
                if canonical_ids in seen_compositions:
                    continue

                exp_score = self._fairness.evaluate_paper_expected_score(candidate)
                if target_score is not None and exp_score is not None:
                    if abs(exp_score - target_score) > half_tol:
                        continue

                # Shuffle presentation order using CSPRNG
                ordered = [q.question_id for q in candidate]
                self._rng.shuffle(ordered)
                q_tuple = tuple(ordered)
                fp = self.compute_fingerprint(paper_id, centre_id, paper_type, version, q_tuple)
                seen_compositions.add(canonical_ids)
                accepted = GeneratedPaper(
                    paper_id=paper_id,
                    centre_id=centre_id,
                    paper_type=paper_type,
                    version=version,
                    question_ids=q_tuple,
                    topic_counts=topic_c,
                    setter_counts=setter_c,
                    difficulty_counts=diff_c,
                    expected_score=exp_score,
                    fingerprint_sha256=fp,
                    algorithm_version=self.ALGORITHM_VERSION,
                    approved=False,
                )
                break

            if accepted is None:
                raise PaperGenerationError(
                    f"Failed to generate constraint- & fairness-compliant paper for {centre_id} (#{idx})"
                )
            papers.append(accepted)

        report = self._fairness.evaluate_batch(papers)
        return papers, report
