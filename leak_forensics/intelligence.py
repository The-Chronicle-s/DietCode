"""Leak Intelligence: TF-IDF + Fuzzy Matching + Bayesian Posteriors + Greedy Set-Cover."""

import difflib
import math
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Sequence, Set, Tuple

from secure_workflow import BalancedCentrePaper

from .matcher import normalize_text


@dataclass(frozen=True)
class LeakIntelCandidate:
    centre_id: str
    paper_id: str
    matched_question_ids: Tuple[str, ...]
    mean_similarity: float
    bayesian_posterior: float
    explanation: str


@dataclass(frozen=True)
class LeakIntelligenceReport:
    total_leaked_items: int
    matched_items: int
    unmatched_items: int
    top_candidates: Tuple[LeakIntelCandidate, ...]
    greedy_collusion_cover: Tuple[str, ...]
    uncertainty_note: str
    disclaimer: str = "Similarity and Bayesian posterior estimates are investigative leads only, not proof of guilt."


class LeakIntelligenceService:
    """Identifies single-centre or colluding-centre leak sources using TF-IDF, fuzzy & Bayesian scoring."""

    def analyze(
        self,
        leaked_texts: Sequence[str],
        question_bank: Dict[str, str],
        centre_papers: Sequence[BalancedCentrePaper],
        fuzzy_threshold: float = 0.65,
    ) -> LeakIntelligenceReport:
        if not leaked_texts or not centre_papers:
            return LeakIntelligenceReport(
                total_leaked_items=len(leaked_texts),
                matched_items=0,
                unmatched_items=len(leaked_texts),
                top_candidates=(),
                greedy_collusion_cover=(),
                uncertainty_note="Insufficient leaked items or generated centre papers for attribution.",
            )

        # Build TF-IDF vectors over question_bank
        norm_bank = {qid: normalize_text(txt) for qid, txt in question_bank.items()}
        doc_tokens = {qid: txt.split() for qid, txt in norm_bank.items()}
        df: Counter = Counter()
        for toks in doc_tokens.values():
            df.update(set(toks))
        num_docs = max(1, len(norm_bank))
        idf = {tok: math.log((num_docs + 1) / (cnt + 1)) + 1.0 for tok, cnt in df.items()}

        def tfidf_vec(tokens: List[str]) -> Dict[str, float]:
            tf = Counter(tokens)
            vec = {t: (c / max(1, len(tokens))) * idf.get(t, 1.0) for t, c in tf.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            return {t: v / norm for t, v in vec.items()}

        bank_vecs = {qid: tfidf_vec(toks) for qid, toks in doc_tokens.items()}

        matched_qids: Dict[str, float] = {}
        unmatched = 0

        for raw in leaked_texts:
            norm_item = normalize_text(raw)
            if not norm_item:
                unmatched += 1
                continue
            qvec = tfidf_vec(norm_item.split())
            best_qid = None
            best_score = 0.0
            for qid, bvec in bank_vecs.items():
                tfidf_sim = sum(qvec.get(t, 0.0) * w for t, w in bvec.items())
                fuzzy_sim = difflib.SequenceMatcher(None, norm_item, norm_bank[qid]).ratio()
                combined = 0.5 * tfidf_sim + 0.5 * fuzzy_sim
                if combined > best_score:
                    best_score = combined
                    best_qid = qid
            if best_qid and best_score >= fuzzy_threshold:
                matched_qids[best_qid] = max(matched_qids.get(best_qid, 0.0), best_score)
            else:
                unmatched += 1

        if not matched_qids:
            return LeakIntelligenceReport(
                total_leaked_items=len(leaked_texts),
                matched_items=0,
                unmatched_items=unmatched,
                top_candidates=(),
                greedy_collusion_cover=(),
                uncertainty_note="No leaked items met similarity threshold; attribution inconclusive.",
            )

        # Bayesian log-likelihood scoring per centre (uniform prior across centres)
        raw_log_scores: List[Tuple[BalancedCentrePaper, List[str], float]] = []
        for p in centre_papers:
            overlap = sorted(set(matched_qids.keys()) & set(p.question_ids))
            if not overlap:
                continue
            mean_sim = sum(matched_qids[q] for q in overlap) / len(overlap)
            # Log-likelihood proportional to overlap count * mean_sim
            log_like = len(overlap) * (1.5 + mean_sim)
            raw_log_scores.append((p, overlap, log_like))

        if not raw_log_scores:
            return LeakIntelligenceReport(
                total_leaked_items=len(leaked_texts),
                matched_items=len(matched_qids),
                unmatched_items=unmatched,
                top_candidates=(),
                greedy_collusion_cover=(),
                uncertainty_note="Matched questions did not appear in any generated centre paper.",
            )

        max_ll = max(x[2] for x in raw_log_scores)
        exp_weights = [math.exp(min(20.0, x[2] - max_ll)) for x in raw_log_scores]
        total_w = sum(exp_weights) or 1.0

        candidates: List[LeakIntelCandidate] = []
        for (p, overlap, _), w in zip(raw_log_scores, exp_weights):
            mean_sim = round(sum(matched_qids[q] for q in overlap) / len(overlap), 4)
            posterior = round(w / total_w, 4)
            candidates.append(
                LeakIntelCandidate(
                    centre_id=p.centre_id,
                    paper_id=p.paper_id,
                    matched_question_ids=tuple(overlap),
                    mean_similarity=mean_sim,
                    bayesian_posterior=posterior,
                    explanation=f"{p.centre_id} matched {len(overlap)}/{len(matched_qids)} leaked items (mean sim {mean_sim:.2f}).",
                )
            )
        candidates.sort(key=lambda c: (-len(c.matched_question_ids), -c.bayesian_posterior))

        # Greedy set-cover to identify minimal single or colluding-centre cover
        remaining = set(matched_qids.keys())
        cover: List[str] = []
        used: Set[str] = set()
        while remaining:
            best_c = None
            best_gain: Set[str] = set()
            for c in candidates:
                if c.centre_id in used:
                    continue
                gain = remaining & set(c.matched_question_ids)
                if len(gain) > len(best_gain):
                    best_gain = gain
                    best_c = c
            if best_c is None or not best_gain:
                break
            used.add(best_c.centre_id)
            cover.append(best_c.centre_id)
            remaining -= best_gain

        return LeakIntelligenceReport(
            total_leaked_items=len(leaked_texts),
            matched_items=len(matched_qids),
            unmatched_items=unmatched,
            top_candidates=tuple(candidates[:5]),
            greedy_collusion_cover=tuple(cover),
            uncertainty_note=(
                f"Top posterior {candidates[0].bayesian_posterior:.2%}; "
                f"minimal cover requires {len(cover)} centre(s) ({', '.join(cover)})."
            ),
        )
