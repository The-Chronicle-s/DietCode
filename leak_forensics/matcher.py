"""Multi-layer forensic question matching and multi-paper attribution."""

import difflib
import hashlib
import math
import re
from collections import Counter
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from paper_generation import GeneratedPaper

from .models import CandidatePaperAttribution, MatchType, QuestionMatch


_PUNCT_RE = re.compile(r"[^a-z0-9\s]+")
_SPACE_RE = re.compile(r"\s+")

# Lightweight domain-agnostic synonym normalization for paraphrase detection
_SYNONYMS: Dict[str, str] = {
    "compute": "calculate",
    "calculate": "calculate",
    "determine": "calculate",
    "find": "calculate",
    "algorithm": "method",
    "procedure": "method",
    "complexity": "cost",
    "runtime": "cost",
    "encrypt": "cipher",
    "encryption": "cipher",
    "decrypt": "decipher",
    "network": "graph",
    "node": "vertex",
    "nodes": "vertex",
    "vertices": "vertex",
    "array": "list",
    "sequence": "list",
    "maximum": "largest",
    "max": "largest",
    "minimum": "smallest",
    "min": "smallest",
    "verify": "check",
    "validate": "check",
}


def normalize_text(text: str) -> str:
    lowered = text.lower()
    cleaned = _PUNCT_RE.sub(" ", lowered)
    return _SPACE_RE.sub(" ", cleaned).strip()


def _tokens(norm_text: str) -> List[str]:
    return [t for t in norm_text.split(" ") if t]


def _canonical_semantic_tokens(norm_text: str) -> List[str]:
    out: List[str] = []
    for tok in _tokens(norm_text):
        stem = tok[:-1] if len(tok) > 4 and tok.endswith("s") else tok
        out.append(_SYNONYMS.get(stem, stem))
    return out


def _char_ngrams(text: str, n: int = 3) -> Counter:
    if len(text) < n:
        return Counter([text]) if text else Counter()
    return Counter(text[i : i + n] for i in range(len(text) - n + 1))


def _cosine_counter(c1: Counter, c2: Counter) -> float:
    if not c1 or not c2:
        return 0.0
    common = set(c1.keys()) & set(c2.keys())
    dot = sum(c1[k] * c2[k] for k in common)
    n1 = math.sqrt(sum(v * v for v in c1.values()))
    n2 = math.sqrt(sum(v * v for v in c2.values()))
    if n1 == 0.0 or n2 == 0.0:
        return 0.0
    return dot / (n1 * n2)


class ForensicMatcher:
    """Runs exact, edited-wording, lightweight semantic, and multi-paper attribution."""

    ALGORITHM_VERSION = "gp-forensics-matcher-v1"

    def __init__(
        self,
        edited_threshold: float = 0.72,
        semantic_threshold: float = 0.55,
    ) -> None:
        self.edited_threshold = edited_threshold
        self.semantic_threshold = semantic_threshold

    def match_questions(
        self,
        leaked_items: Sequence[str],
        question_bank: Dict[str, str],
        question_setters: Optional[Dict[str, str]] = None,
    ) -> List[QuestionMatch]:
        norm_bank: Dict[str, str] = {qid: normalize_text(txt) for qid, txt in question_bank.items()}
        hash_index: Dict[str, str] = {
            hashlib.sha256(ntxt.encode("utf-8")).hexdigest(): qid for qid, ntxt in norm_bank.items()
        }
        bank_tokens: Dict[str, Set[str]] = {qid: set(_tokens(ntxt)) for qid, ntxt in norm_bank.items()}
        bank_sem_toks: Dict[str, Counter] = {
            qid: Counter(_canonical_semantic_tokens(ntxt)) for qid, ntxt in norm_bank.items()
        }
        bank_sem_grams: Dict[str, Counter] = {
            qid: _char_ngrams(ntxt, 4) for qid, ntxt in norm_bank.items()
        }

        matches: List[QuestionMatch] = []
        for idx, raw_item in enumerate(leaked_items):
            norm_item = normalize_text(raw_item)
            if not norm_item:
                matches.append(
                    QuestionMatch(
                        leak_index=idx,
                        matched_question_id=None,
                        match_type=MatchType.UNMATCHED,
                        text_similarity=0.0,
                        semantic_similarity=0.0,
                        setter_id=None,
                        explanation="Empty or non-text item; unmatched.",
                    )
                )
                continue

            item_hash = hashlib.sha256(norm_item.encode("utf-8")).hexdigest()
            if item_hash in hash_index:
                qid = hash_index[item_hash]
                matches.append(
                    QuestionMatch(
                        leak_index=idx,
                        matched_question_id=qid,
                        match_type=MatchType.EXACT,
                        text_similarity=1.0,
                        semantic_similarity=1.0,
                        setter_id=question_setters.get(qid) if question_setters else None,
                        explanation=f"Exact normalized text & SHA-256 match with {qid}.",
                    )
                )
                continue

            item_toks = set(_tokens(norm_item))
            item_sem_toks = Counter(_canonical_semantic_tokens(norm_item))
            item_sem_grams = _char_ngrams(norm_item, 4)

            best_qid: Optional[str] = None
            best_text_sim = 0.0
            best_sem_sim = 0.0
            best_combined = 0.0

            for qid, ntxt in norm_bank.items():
                seq_sim = difflib.SequenceMatcher(None, norm_item, ntxt).ratio()
                btoks = bank_tokens[qid]
                union_len = len(item_toks | btoks)
                jaccard = (len(item_toks & btoks) / union_len) if union_len else 0.0
                text_sim = 0.5 * seq_sim + 0.5 * jaccard
                sem_tok_sim = _cosine_counter(item_sem_toks, bank_sem_toks[qid])
                sem_gram_sim = _cosine_counter(item_sem_grams, bank_sem_grams[qid])
                sem_sim = 0.7 * sem_tok_sim + 0.3 * sem_gram_sim
                combined = max(text_sim, sem_sim)
                if combined > best_combined:
                    best_combined = combined
                    best_qid = qid
                    best_text_sim = round(text_sim, 4)
                    best_sem_sim = round(sem_sim, 4)

            setter = question_setters.get(best_qid) if (best_qid and question_setters) else None
            if best_qid and best_text_sim >= self.edited_threshold:
                matches.append(
                    QuestionMatch(
                        leak_index=idx,
                        matched_question_id=best_qid,
                        match_type=MatchType.EDITED_WORDING,
                        text_similarity=best_text_sim,
                        semantic_similarity=best_sem_sim,
                        setter_id=setter,
                        explanation=f"Wording-edited match ({best_text_sim:.2f} text similarity) with {best_qid}.",
                    )
                )
            elif best_qid and best_sem_sim >= self.semantic_threshold:
                matches.append(
                    QuestionMatch(
                        leak_index=idx,
                        matched_question_id=best_qid,
                        match_type=MatchType.SEMANTIC_APPROXIMATE,
                        text_similarity=best_text_sim,
                        semantic_similarity=best_sem_sim,
                        setter_id=setter,
                        explanation=(
                            f"Approximate semantic/paraphrase similarity ({best_sem_sim:.2f}) with {best_qid}; "
                            "not proof of a leak on its own."
                        ),
                    )
                )
            else:
                matches.append(
                    QuestionMatch(
                        leak_index=idx,
                        matched_question_id=None,
                        match_type=MatchType.UNMATCHED,
                        text_similarity=best_text_sim,
                        semantic_similarity=best_sem_sim,
                        setter_id=None,
                        explanation="Unmatched / potentially fabricated content (does not match known question bank).",
                    )
                )
        return matches

    def attribute_papers(
        self,
        matches: Sequence[QuestionMatch],
        papers: Sequence[GeneratedPaper],
        max_candidates: int = 3,
    ) -> Tuple[CandidatePaperAttribution, ...]:
        matched_by_qid: Dict[str, QuestionMatch] = {
            m.matched_question_id: m
            for m in matches
            if m.matched_question_id is not None and m.match_type != MatchType.UNMATCHED
        }
        if not matched_by_qid or not papers:
            return ()

        remaining_qids = set(matched_by_qid.keys())
        total_matched = len(remaining_qids)
        attributions: List[CandidatePaperAttribution] = []

        # Greedy set-cover up to 3 candidate source papers
        used_papers: Set[str] = set()
        for _ in range(max_candidates):
            if not remaining_qids:
                break
            best_paper: Optional[GeneratedPaper] = None
            best_overlap: Set[str] = set()
            for p in papers:
                if p.paper_id in used_papers:
                    continue
                overlap = remaining_qids & set(p.question_ids)
                if len(overlap) > len(best_overlap):
                    best_overlap = overlap
                    best_paper = p
            if best_paper is None or not best_overlap:
                break

            used_papers.add(best_paper.paper_id)
            exact_c = sum(
                1 for qid in best_overlap if matched_by_qid[qid].match_type == MatchType.EXACT
            )
            approx_c = len(best_overlap) - exact_c
            ratio = round(len(best_overlap) / total_matched, 4)
            overlap_score = round((exact_c * 1.0 + approx_c * 0.7) / total_matched, 4)
            attributions.append(
                CandidatePaperAttribution(
                    paper_id=best_paper.paper_id,
                    centre_id=best_paper.centre_id,
                    matched_question_ids=tuple(sorted(best_overlap)),
                    exact_count=exact_c,
                    approximate_count=approx_c,
                    estimated_contribution_ratio=ratio,
                    overlap_score=overlap_score,
                    explanation=(
                        f"Paper {best_paper.paper_id} ({best_paper.centre_id}) accounts for {len(best_overlap)}/{total_matched} "
                        f"matched questions ({exact_c} exact, {approx_c} approximate)."
                    ),
                )
            )
            remaining_qids -= best_overlap

        return tuple(attributions)
