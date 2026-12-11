"""Stage 2: Balanced Paper Generation & Deterministic HMAC-SHA256 Option Permutation."""

import hashlib
import hmac
import random
import secrets
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .split_vault import BlindQuestionIndexEntry


DEFAULT_DIFFICULTY_QUOTA: Dict[int, int] = {1: 1, 2: 2, 3: 3, 4: 2, 5: 1}  # 9 per topic, avg = 3.0


class BalancedGenerationError(Exception):
    """Raised when difficulty quotas, setter caps, uniqueness, or lock rules fail."""


class SeededHMACRandom(random.Random):
    """Deterministic CSPRNG stream driven by HMAC-SHA256(derived_seed, counter)."""

    def __init__(self, seed_bytes: bytes) -> None:
        self._key = seed_bytes
        self._counter = 0
        super().__init__(0)

    def getrandbits(self, k: int) -> int:
        needed_bytes = (k + 7) // 8
        buf = bytearray()
        while len(buf) < needed_bytes:
            self._counter += 1
            block = hmac.new(self._key, self._counter.to_bytes(8, "big"), hashlib.sha256).digest()
            buf.extend(block)
        val = int.from_bytes(buf[:needed_bytes], "big")
        return val >> (needed_bytes * 8 - k)

    def random(self) -> float:
        return self.getrandbits(53) / (1 << 53)


@dataclass(frozen=True)
class BalancedCentrePaper:
    """Generated metadata-only centre paper with deterministic option-permutation commitments."""

    centre_id: str
    paper_id: str
    session_id: str
    policy_version: str
    question_ids: Tuple[str, ...]
    total_marks: int
    average_difficulty: float
    topic_counts: Dict[str, int]
    setter_counts: Dict[str, int]
    difficulty_counts: Dict[int, int]
    option_perm_commitments: Dict[str, str]  # question_id -> SHA-256(perm)


@dataclass(frozen=True)
class BatchGenerationReport:
    """Measured uniqueness and overlap statistics across all generated centre papers."""

    centre_count: int
    unique_paper_count: int
    min_pairwise_overlap: int
    avg_pairwise_overlap: float
    max_pairwise_overlap: int
    average_difficulty: float
    locked: bool


class OptionPermutator:
    """Deterministic HMAC-SHA256 option permutation using a separate server-only HMAC key."""

    def __init__(self, hmac_key: Optional[bytes] = None) -> None:
        self._hmac_key = hmac_key or secrets.token_bytes(32)

    def permute_for_question(
        self,
        centre_id: str,
        paper_id: str,
        question_id: str,
        session_id: str,
        seed_digest: str,
    ) -> Tuple[str, ...]:
        """Return deterministic permutation of ('A', 'B', 'C', 'D') for (centre, paper, question)."""
        msg = f"{centre_id}|{paper_id}|{question_id}|{session_id}|{seed_digest}".encode("utf-8")
        digest = hmac.new(self._hmac_key, msg, hashlib.sha256).digest()
        items = ["A", "B", "C", "D"]
        # Deterministic Fisher-Yates using digest bytes
        for i in range(3, 0, -1):
            j = digest[3 - i] % (i + 1)
            items[i], items[j] = items[j], items[i]
        return tuple(items)

    def commitment(self, perm: Tuple[str, ...], centre_id: str, question_id: str) -> str:
        return hashlib.sha256(f"{centre_id}|{question_id}|{''.join(perm)}".encode("utf-8")).hexdigest()

    @staticmethod
    def apply_permutation_to_question(
        decrypted_q: Dict[str, str],
        perm: Tuple[str, ...],
    ) -> Dict[str, str]:
        """Reorder options A-D according to perm while preserving correct_option."""
        orig_options = {
            "A": decrypted_q["option_A"],
            "B": decrypted_q["option_B"],
            "C": decrypted_q["option_C"],
            "D": decrypted_q["option_D"],
        }
        orig_correct = decrypted_q["correct_option"]
        new_labels = ("A", "B", "C", "D")
        new_correct = new_labels[perm.index(orig_correct)]
        return {
            "question_text": decrypted_q["question_text"],
            "option_A": orig_options[perm[0]],
            "option_B": orig_options[perm[1]],
            "option_C": orig_options[perm[2]],
            "option_D": orig_options[perm[3]],
            "correct_option": new_correct,
            "explanation": decrypted_q["explanation"],
        }


class BalancedPaperGenerator:
    """Metadata-only generator enforcing 90 Q, 9/topic, <=6/setter, and exact difficulty quotas."""

    POLICY_VERSION = "gp-balanced-v1"

    def __init__(self, permutator: Optional[OptionPermutator] = None) -> None:
        self._permutator = permutator or OptionPermutator()
        self.locked = False

    def generate_papers(
        self,
        blind_index: Sequence[BlindQuestionIndexEntry],
        derived_seed: bytes,
        session_id: str,
        centre_count: int = 500,
        difficulty_quota: Optional[Dict[int, int]] = None,
        variant: str = "A",
    ) -> Tuple[List[BalancedCentrePaper], BatchGenerationReport, Dict[str, Dict[str, Tuple[str, ...]]]]:
        if self.locked:
            raise BalancedGenerationError("Paper generation is locked for this session")
        if variant not in ("A", "B"):
            raise BalancedGenerationError("Paper variant must be 'A' or 'B'")
        if not (1 <= centre_count <= 500):
            raise BalancedGenerationError("centre_count must be between 1 and 500")

        eligible = [q for q in blind_index if q.approved and q.marks == 1]
        by_topic_diff: Dict[str, Dict[int, List[BlindQuestionIndexEntry]]] = defaultdict(lambda: defaultdict(list))
        for q in eligible:
            by_topic_diff[q.topic][q.difficulty].append(q)

        topics = sorted(by_topic_diff.keys())
        if len(topics) != 10:
            raise BalancedGenerationError(f"Expected 10 topics in Blind Selection Index, got {len(topics)}")

        if difficulty_quota is not None:
            quota = dict(difficulty_quota)
        else:
            can_use_default = all(
                len(by_topic_diff[t].get(lvl, [])) >= needed
                for t in topics
                for lvl, needed in DEFAULT_DIFFICULTY_QUOTA.items()
            )
            if can_use_default:
                quota = dict(DEFAULT_DIFFICULTY_QUOTA)
            else:
                quota = self._compute_adaptive_quota(by_topic_diff, topics)

        if sum(quota.values()) != 9:
            raise BalancedGenerationError("Difficulty quota per topic must sum to exactly 9 questions")

        for topic in topics:
            for level, needed in quota.items():
                avail = len(by_topic_diff[topic].get(level, []))
                if avail < needed:
                    raise BalancedGenerationError(
                        f"Insufficient Level {level} questions in topic '{topic}': need {needed}, have {avail}"
                    )

        variant_seed = hmac.new(derived_seed, f"ghostpaper-variant:{variant}".encode("utf-8"), hashlib.sha256).digest()
        rng = SeededHMACRandom(variant_seed)
        seed_digest = hashlib.sha256(variant_seed).hexdigest()
        usage_count: Dict[str, int] = defaultdict(int)
        seen_compositions: set[Tuple[str, ...]] = set()
        papers: List[BalancedCentrePaper] = []
        raw_permutations: Dict[str, Dict[str, Tuple[str, ...]]] = {}

        for idx in range(1, centre_count + 1):
            centre_id = f"CTR-{idx:03d}"
            paper_id = f"GP-{session_id}-{centre_id}-{variant}"
            chosen: Optional[List[BlindQuestionIndexEntry]] = None

            for _ in range(100):
                candidate: List[BlindQuestionIndexEntry] = []
                setter_counts: Dict[str, int] = defaultdict(int)
                failed = False

                for topic in topics:
                    for level in sorted(quota.keys()):
                        needed = quota[level]
                        pool = list(by_topic_diff[topic][level])
                        rng.shuffle(pool)
                        # Prefer least-used questions to minimize pairwise overlap across 500 centres
                        pool.sort(key=lambda item: usage_count[item.question_id])
                        picked = 0
                        for q in pool:
                            if setter_counts[q.setter_id] < 6:
                                candidate.append(q)
                                setter_counts[q.setter_id] += 1
                                picked += 1
                                if picked == needed:
                                    break
                        if picked < needed:
                            failed = True
                            break
                    if failed:
                        break

                if failed or len(candidate) != 90:
                    continue

                canonical_qids = tuple(sorted(q.question_id for q in candidate))
                if len(set(canonical_qids)) != 90 or canonical_qids in seen_compositions:
                    continue
                chosen = candidate
                seen_compositions.add(canonical_qids)
                break

            if chosen is None:
                raise BalancedGenerationError(f"Could not satisfy constraints for {centre_id}")

            for q in chosen:
                usage_count[q.question_id] += 1

            rng.shuffle(chosen)
            qids = tuple(q.question_id for q in chosen)
            topic_c: Dict[str, int] = defaultdict(int)
            setter_c: Dict[str, int] = defaultdict(int)
            diff_c: Dict[int, int] = defaultdict(int)
            perm_commits: Dict[str, str] = {}
            paper_perms: Dict[str, Tuple[str, ...]] = {}

            for q in chosen:
                topic_c[q.topic] += 1
                setter_c[q.setter_id] += 1
                diff_c[q.difficulty] += 1
                perm = self._permutator.permute_for_question(centre_id, paper_id, q.question_id, session_id, seed_digest)
                paper_perms[q.question_id] = perm
                perm_commits[q.question_id] = self._permutator.commitment(perm, centre_id, q.question_id)

            avg_diff = round(sum(q.difficulty for q in chosen) / 90.0, 4)
            papers.append(
                BalancedCentrePaper(
                    centre_id=centre_id,
                    paper_id=paper_id,
                    session_id=session_id,
                    policy_version=self.POLICY_VERSION,
                    question_ids=qids,
                    total_marks=90,
                    average_difficulty=avg_diff,
                    topic_counts=dict(topic_c),
                    setter_counts=dict(setter_c),
                    difficulty_counts=dict(diff_c),
                    option_perm_commitments=perm_commits,
                )
            )
            raw_permutations[centre_id] = paper_perms

        # Measure actual pairwise overlap across generated papers
        qsets = [set(p.question_ids) for p in papers]
        if len(qsets) < 2:
            min_ov, avg_ov, max_ov = 0, 0.0, 0
        else:
            overlaps: List[int] = []
            # Sample up to 2,000 pairs deterministically if 500 papers (124,750 pairs) or compute all if <= 60 papers
            if len(qsets) <= 60:
                for i in range(len(qsets)):
                    for j in range(i + 1, len(qsets)):
                        overlaps.append(len(qsets[i] & qsets[j]))
            else:
                for i in range(0, len(qsets), 2):
                    for j in range(i + 1, min(i + 10, len(qsets))):
                        overlaps.append(len(qsets[i] & qsets[j]))
            min_ov = min(overlaps)
            max_ov = max(overlaps)
            avg_ov = round(sum(overlaps) / len(overlaps), 2)

        report = BatchGenerationReport(
            centre_count=len(papers),
            unique_paper_count=len(seen_compositions),
            min_pairwise_overlap=min_ov,
            avg_pairwise_overlap=avg_ov,
            max_pairwise_overlap=max_ov,
            average_difficulty=papers[0].average_difficulty if papers else 0.0,
            locked=self.locked,
        )
        self.verify_generated_batch(papers, blind_index, quota)
        return papers, report, raw_permutations

    @staticmethod
    def _compute_adaptive_quota(
        by_topic_diff: Dict[str, Dict[int, List[BlindQuestionIndexEntry]]],
        topics: Sequence[str],
    ) -> Dict[int, int]:
        """Compute proportional 9-question quota per topic when a dataset uses a subset of levels (e.g. Easy/Med/Hard)."""
        min_avail = {
            lvl: min(len(by_topic_diff[t].get(lvl, [])) for t in topics)
            for lvl in range(1, 6)
        }
        present = {lvl: cnt for lvl, cnt in min_avail.items() if cnt > 0}
        total_min = sum(present.values())
        if total_min < 9:
            raise BalancedGenerationError("Insufficient approved questions across topics to pick 9 per topic")

        quota: Dict[int, int] = {lvl: int((9 * cnt) // total_min) for lvl, cnt in present.items()}
        # Ensure every present level gets at least 1 if possible, then distribute remainder to largest pools
        for lvl in sorted(present.keys()):
            if quota[lvl] == 0 and sum(quota.values()) < 9:
                quota[lvl] = 1
        while sum(quota.values()) < 9:
            best_lvl = max(
                (lvl for lvl in present if quota[lvl] < present[lvl]),
                key=lambda lvl: (present[lvl] - quota[lvl], -lvl),
            )
            quota[best_lvl] += 1
        while sum(quota.values()) > 9:
            rem_lvl = max(
                (lvl for lvl in present if quota[lvl] > 1),
                key=lambda lvl: quota[lvl],
            )
            quota[rem_lvl] -= 1
        return {lvl: cnt for lvl, cnt in quota.items() if cnt > 0}

    @staticmethod
    def verify_generated_batch(
        papers: Sequence[BalancedCentrePaper],
        blind_index: Sequence[BlindQuestionIndexEntry],
        difficulty_quota: Optional[Dict[int, int]] = None,
    ) -> Dict[str, Any]:
        """Post-generation verification of all structural, fairness, and uniqueness constraints."""
        quota = difficulty_quota or dict(DEFAULT_DIFFICULTY_QUOTA)
        valid_qids = {q.question_id for q in blind_index if q.approved}
        seen_compositions: set[Tuple[str, ...]] = set()
        expected_diff_totals = {lvl: cnt * 10 for lvl, cnt in quota.items() if cnt > 0}

        for paper in papers:
            if len(paper.question_ids) != 90 or len(set(paper.question_ids)) != 90:
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: expected 90 unique questions")
            if not set(paper.question_ids).issubset(valid_qids):
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: invalid question ID detected")
            if paper.total_marks != 90:
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: expected 90 marks")
            if len(paper.topic_counts) != 10 or any(c != 9 for c in paper.topic_counts.values()):
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: topic distribution != 9x10")
            if any(c > 6 for c in paper.setter_counts.values()):
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: setter cap > 6")
            if dict(paper.difficulty_counts) != expected_diff_totals:
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: difficulty distribution mismatch")
            canonical = tuple(sorted(paper.question_ids))
            if canonical in seen_compositions:
                raise BalancedGenerationError(f"Constraint failure on {paper.paper_id}: duplicate composition")
            seen_compositions.add(canonical)

        return {
            "verified": True,
            "paper_count": len(papers),
            "unique_compositions": len(seen_compositions),
            "expected_difficulty_totals": expected_diff_totals,
        }
