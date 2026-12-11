from dataclasses import dataclass, field
import difflib
import hashlib
import json
from pathlib import Path
import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

try:
    from rapidfuzz import fuzz, process as rf_process

    RAPIDFUZZ_AVAILABLE = True
except ImportError:  # pragma: no cover
    RAPIDFUZZ_AVAILABLE = False

try:
    from sentence_transformers import SentenceTransformer

    SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    SENTENCE_TRANSFORMERS_AVAILABLE = False


@dataclass
class MatchingConfig:
    """Configurable thresholds for multi-layer question matching.

    Note: Default thresholds are initial heuristics for prototype testing,
    not scientifically validated cutoffs. Calibrate against realistic
    synthetic or historical leak datasets before production use.
    """

    min_similarity_threshold: float = 0.20
    fuzzy_match_threshold: float = 0.72
    modified_word_overlap_threshold: float = 0.55
    semantic_match_threshold: float = 0.35
    strong_match_threshold: float = 0.70
    moderate_match_threshold: float = 0.40
    ambiguity_margin: float = 0.05
    keyword_weight: float = 0.50
    tfidf_weight: float = 0.50
    min_chunk_words: int = 3
    top_k_candidates: int = 3
    enable_semantic: bool = True
    semantic_model_name: str = "all-MiniLM-L6-v2"


DEFAULT_MATCHING_CONFIG = MatchingConfig()

UNMATCHED_REASONS = [
    "Genuinely fabricated question not from the exam bank",
    "Heavy paraphrasing beyond lexical/semantic thresholds",
    "OCR errors or severe text corruption",
    "Incomplete or truncated question text",
    "Question missing from the current question-bank snapshot",
]


def normalize_text(text: str) -> str:
    """Normalize whitespace, case, and harmless trailing punctuation while preserving math/units."""
    if not text:
        return ""
    # Collapse repeated spaces and line breaks into single spaces.
    cleaned = re.sub(r"\s+", " ", text).strip().lower()
    # Strip harmless leading/trailing sentence punctuation without stripping math operators or units.
    cleaned = cleaned.strip(" \t\r\n?!.:;\"'")
    # Normalize spaces around common punctuation like commas without altering formulas.
    cleaned = re.sub(r"\s+([,?!.;:])", r"\1", cleaned)
    return cleaned


def _tokenize_words(text: str) -> list[str]:
    """Tokenize text into words while preserving math tokens and decimal numbers."""
    return re.findall(r"[A-Za-z0-9]+(?:[./^+\-*=][A-Za-z0-9]+)*", text.lower())


def analyze_word_diff(original_text: str, leaked_text: str) -> dict:
    """Identify added, removed, and replaced words between original and leaked text."""
    orig_words = _tokenize_words(original_text)
    leak_words = _tokenize_words(leaked_text)

    matcher = difflib.SequenceMatcher(None, orig_words, leak_words)
    added: list[str] = []
    removed: list[str] = []
    replaced: list[dict] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "insert":
            added.extend(leak_words[j1:j2])
        elif tag == "delete":
            removed.extend(orig_words[i1:i2])
        elif tag == "replace":
            orig_seg = " ".join(orig_words[i1:i2])
            leak_seg = " ".join(leak_words[j1:j2])
            replaced.append({"original": orig_seg, "leaked": leak_seg})

    return {
        "added_words": added,
        "removed_words": removed,
        "replaced_words": replaced,
        "has_changes": bool(added or removed or replaced),
    }


def _classify_fuzzy_vs_modified(
    original_text: str,
    leaked_text: str,
    diff: dict,
) -> str:
    """Distinguish minor spelling/punctuation edits (FUZZY) from word-level changes (MODIFIED)."""
    if not diff["has_changes"]:
        return "FUZZY"

    # If words were added or removed, treat as MODIFIED.
    if diff["added_words"] or diff["removed_words"]:
        return "MODIFIED"

    # If replacements are all very close spelling typos (ratio >= 0.75), classify as FUZZY;
    # otherwise (e.g., 'primary' -> 'main'), classify as MODIFIED.
    for pair in diff["replaced_words"]:
        orig_w = pair["original"]
        leak_w = pair["leaked"]
        char_sim = difflib.SequenceMatcher(None, orig_w, leak_w).ratio()
        if char_sim < 0.75:
            return "MODIFIED"
    return "FUZZY"


@dataclass
class QuestionBankIndex:
    """Reusable precomputed index over a question bank for fast matching up to 3,000+ items."""

    questions: list[dict]
    config: MatchingConfig = field(default_factory=lambda: DEFAULT_MATCHING_CONFIG)
    questions_by_id: dict[int, dict] = field(init=False)
    normalized_texts: list[str] = field(init=False)
    exact_lookup: dict[str, list[int]] = field(init=False)
    word_vectorizer: TfidfVectorizer = field(init=False)
    word_matrix: object = field(init=False)
    char_vectorizer: TfidfVectorizer = field(init=False)
    char_matrix: object = field(init=False)
    semantic_backend: str = field(init=False)
    semantic_model: object = field(init=False, default=None)
    semantic_embeddings: object = field(init=False, default=None)

    def __post_init__(self):
        self.questions_by_id = {q["id"]: q for q in self.questions}
        self.normalized_texts = [normalize_text(q["text"]) for q in self.questions]

        self.exact_lookup = {}
        for q, norm in zip(self.questions, self.normalized_texts):
            self.exact_lookup.setdefault(norm, []).append(q["id"])

        corpus = [
            f"{q['text']} {' '.join(q.get('keywords', []))}".strip()
            for q in self.questions
        ]
        if corpus:
            self.word_vectorizer = TfidfVectorizer(
                stop_words="english",
                ngram_range=(1, 2),
            )
            self.word_matrix = self.word_vectorizer.fit_transform(corpus)

            self.char_vectorizer = TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
            )
            self.char_matrix = self.char_vectorizer.fit_transform(
                [q["text"].lower() for q in self.questions]
            )
        else:
            self.word_vectorizer = TfidfVectorizer()
            self.word_matrix = None
            self.char_vectorizer = TfidfVectorizer()
            self.char_matrix = None

        self._init_semantic_backend()

    def _init_semantic_backend(self):
        """Initialize local SentenceTransformer if available and cached; else use local TF-IDF fallback."""
        if not self.config.enable_semantic:
            self.semantic_backend = "disabled"
            return

        if SENTENCE_TRANSFORMERS_AVAILABLE and self.questions:
            try:
                model = SentenceTransformer(
                    self.config.semantic_model_name,
                    local_files_only=True,
                )
                self.semantic_model = model
                self.semantic_embeddings = model.encode(
                    [q["text"] for q in self.questions],
                    normalize_embeddings=True,
                    show_progress_bar=False,
                )
                self.semantic_backend = f"sentence_transformers:{self.config.semantic_model_name}"
                return
            except Exception:
                # Fall back gracefully if model is not cached locally or fails to load.
                pass

        self.semantic_backend = "tfidf_lexical_fallback"


_INDEX_CACHE: dict[tuple, QuestionBankIndex] = {}


def get_or_build_index(
    questions: list[dict],
    config: MatchingConfig = DEFAULT_MATCHING_CONFIG,
) -> QuestionBankIndex:
    """Return a cached QuestionBankIndex for the given questions and config."""
    sig_source = "|".join(f"{q.get('id')}:{q.get('text', '')}" for q in questions)
    digest = hashlib.sha256(sig_source.encode("utf-8")).hexdigest()[:16]
    cache_key = (
        len(questions),
        digest,
        config.enable_semantic,
        config.semantic_model_name,
    )
    if cache_key not in _INDEX_CACHE:
        _INDEX_CACHE[cache_key] = QuestionBankIndex(questions=questions, config=config)
    return _INDEX_CACHE[cache_key]


_OPTION_LINE_RE = re.compile(
    r"^(?:[A-Da-d][\).:\]]|\([A-Da-d]\)|Option\s+[A-Da-d][\).:\]]|\d{1,2}[\)])\s+",
    re.IGNORECASE,
)
_PAGE_MARKER_RE = re.compile(r"^page\s+\d+(?:\s+of\s+\d+)?$", re.IGNORECASE)
_WATERMARK_ONLY_RE = re.compile(r"^WM-[A-Z0-9]+(?:-[A-Z0-9]+)+$", re.IGNORECASE)
_QUESTION_PREFIX_RE = re.compile(r"^(?:Q\.?\s*\d{1,4}|\d{1,4})\s*[\).:\-]\s+", re.IGNORECASE)


def split_into_chunks(
    leaked_text: str,
    min_words: int | None = None,
    config: MatchingConfig = DEFAULT_MATCHING_CONFIG,
) -> list[str]:
    """Split leaked text into question-like chunks on ?, newlines, or sentence boundaries."""
    if not leaked_text or not leaked_text.strip():
        return []

    word_floor = config.min_chunk_words if min_words is None else min_words
    raw_chunks = re.split(
        r"(?<=[?])\s+|\n+|(?<=[.!])\s+(?=[A-Z])",
        leaked_text.strip(),
    )
    cleaned_chunks: list[str] = []
    for raw in raw_chunks:
        chunk = raw.strip()
        if not chunk:
            continue
        if _PAGE_MARKER_RE.match(chunk) or _WATERMARK_ONLY_RE.match(chunk):
            continue
        if _OPTION_LINE_RE.match(chunk):
            continue
        chunk = _QUESTION_PREFIX_RE.sub("", chunk).strip()
        if chunk and len(chunk.split()) >= word_floor:
            cleaned_chunks.append(chunk)
    return cleaned_chunks


def _compute_fuzzy_scores(norm_query: str, index: QuestionBankIndex) -> list[float]:
    """Compute fuzzy similarity scores (0..1) against all normalized bank questions.

    Uses RapidFuzz when installed; otherwise pre-filters via vectorized char n-gram
    TF-IDF and computes blended SequenceMatcher + token-overlap scores on top candidates
    for O(1)-like responsiveness even on 3,000-question banks.
    """
    n = len(index.normalized_texts)
    if n == 0:
        return []

    if RAPIDFUZZ_AVAILABLE:
        w_scores = rf_process.cdist([norm_query], index.normalized_texts, scorer=fuzz.WRatio)[0]
        t_scores = rf_process.cdist([norm_query], index.normalized_texts, scorer=fuzz.token_set_ratio)[0]
        return [
            round((0.6 * float(w) + 0.4 * float(t)) / 100.0, 4)
            for w, t in zip(w_scores, t_scores)
        ]

    # Fast vectorized pre-filter using character n-gram cosine similarity
    if index.char_matrix is not None:
        q_char = index.char_vectorizer.transform([norm_query])
        char_sims = cosine_similarity(q_char, index.char_matrix).flatten()
    else:
        char_sims = [0.0] * n

    top_k_filter = min(25, n)
    top_indices = sorted(range(n), key=lambda i: char_sims[i], reverse=True)[:top_k_filter]

    q_tokens = set(_tokenize_words(norm_query))
    scores = [round(float(char_sims[i]) * 0.85, 4) for i in range(n)]

    for i in top_indices:
        target = index.normalized_texts[i]
        seq_ratio = difflib.SequenceMatcher(None, norm_query, target).ratio()
        t_tokens = set(_tokenize_words(target))
        if q_tokens and t_tokens:
            overlap = len(q_tokens & t_tokens)
            token_dice = (2.0 * overlap) / (len(q_tokens) + len(t_tokens))
            token_contain = overlap / min(len(q_tokens), len(t_tokens))
            token_score = 0.6 * token_dice + 0.4 * token_contain
        else:
            token_score = 0.0

        blended = 0.45 * seq_ratio + 0.30 * token_score + 0.25 * float(char_sims[i])
        scores[i] = round(min(1.0, blended), 4)

    return scores


def _compute_semantic_scores(chunk: str, index: QuestionBankIndex) -> list[float]:
    """Compute semantic similarity scores using SentenceTransformer or local TF-IDF fallback."""
    if not index.questions or index.semantic_backend == "disabled":
        return [0.0] * len(index.questions)

    if index.semantic_model is not None and index.semantic_embeddings is not None:
        query_emb = index.semantic_model.encode(
            [chunk],
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        sims = (index.semantic_embeddings @ query_emb.T).flatten()
        return [round(max(0.0, float(s)), 4) for s in sims]

    # Local fallback: blend word n-gram TF-IDF and char_wb TF-IDF cosine similarity.
    if index.word_matrix is None or index.char_matrix is None:
        return [0.0] * len(index.questions)

    q_word = index.word_vectorizer.transform([chunk])
    q_char = index.char_vectorizer.transform([chunk.lower()])
    word_sims = cosine_similarity(q_word, index.word_matrix).flatten()
    char_sims = cosine_similarity(q_char, index.char_matrix).flatten()

    return [
        round(0.65 * float(ws) + 0.35 * float(cs), 4)
        for ws, cs in zip(word_sims, char_sims)
    ]


def match_chunk_detailed(
    chunk: str,
    index: QuestionBankIndex,
    config: MatchingConfig | None = None,
) -> dict:
    """Run the 4-layer ordered matching pipeline on a single leaked question chunk."""
    cfg = config or index.config
    if not index.questions or not chunk or not chunk.strip():
        return {
            "leaked_text": chunk,
            "matched_question_id": None,
            "original_text": None,
            "topic": None,
            "match_type": "UNMATCHED",
            "exact_score": 0.0,
            "fuzzy_score": 0.0,
            "semantic_score": 0.0,
            "primary_score": 0.0,
            "word_diff": {"added_words": [], "removed_words": [], "replaced_words": [], "has_changes": False},
            "alternative_candidates": [],
            "is_ambiguous": False,
            "ambiguity_reason": "",
            "semantic_backend": index.semantic_backend,
            "explanation": "Empty input or empty question bank.",
            "possible_unmatched_reasons": UNMATCHED_REASONS,
        }

    norm_query = normalize_text(chunk)

    # Layer 1: Exact normalized matching
    exact_ids = index.exact_lookup.get(norm_query, [])
    if exact_ids:
        matched_id = exact_ids[0]
        matched_q = index.questions_by_id[matched_id]
        is_ambiguous = len(exact_ids) > 1
        alt_candidates = [
            {
                "question_id": qid,
                "score": 1.0,
                "method": "EXACT",
                "text": index.questions_by_id[qid]["text"],
            }
            for qid in exact_ids[: cfg.top_k_candidates]
        ]
        return {
            "leaked_text": chunk,
            "matched_question_id": matched_id,
            "original_text": matched_q["text"],
            "topic": matched_q.get("topic"),
            "match_type": "EXACT",
            "exact_score": 1.0,
            "fuzzy_score": 1.0,
            "semantic_score": 1.0,
            "primary_score": 1.0,
            "word_diff": {"added_words": [], "removed_words": [], "replaced_words": [], "has_changes": False},
            "alternative_candidates": alt_candidates,
            "is_ambiguous": is_ambiguous,
            "ambiguity_reason": (
                f"Multiple bank questions ({exact_ids}) share the exact normalized text."
                if is_ambiguous
                else ""
            ),
            "semantic_backend": index.semantic_backend,
            "explanation": (
                f"Exact normalized match with Question ID {matched_id} "
                "(after whitespace, case, and trailing punctuation normalization)."
            ),
            "possible_unmatched_reasons": [],
        }

    # Layer 2 & Layer 4: Compute fuzzy and semantic scores across the bank
    fuzzy_scores = _compute_fuzzy_scores(norm_query, index)
    semantic_scores = _compute_semantic_scores(chunk, index)

    # Build ranked candidate list using max signal strength without hiding individual scores
    candidates = []
    for i, q in enumerate(index.questions):
        f_score = fuzzy_scores[i]
        s_score = semantic_scores[i]
        rank_score = max(f_score, s_score)
        candidates.append(
            {
                "idx": i,
                "question_id": q["id"],
                "text": q["text"],
                "topic": q.get("topic"),
                "fuzzy_score": f_score,
                "semantic_score": s_score,
                "rank_score": rank_score,
            }
        )

    candidates.sort(key=lambda c: (-c["rank_score"], -c["fuzzy_score"], c["question_id"]))
    top1 = candidates[0]
    top2 = candidates[1] if len(candidates) > 1 else None

    # Layer 3: Modified-text analysis on top candidate
    diff = analyze_word_diff(top1["text"], chunk)

    # Determine match type in ordered priority: FUZZY/MODIFIED -> SEMANTIC -> UNMATCHED
    if top1["fuzzy_score"] >= cfg.fuzzy_match_threshold:
        match_type = _classify_fuzzy_vs_modified(top1["text"], chunk, diff)
        primary_score = top1["fuzzy_score"]
    elif top1["fuzzy_score"] >= cfg.modified_word_overlap_threshold and diff["has_changes"]:
        match_type = "MODIFIED"
        primary_score = top1["fuzzy_score"]
    elif cfg.enable_semantic and top1["semantic_score"] >= cfg.semantic_match_threshold:
        match_type = "SEMANTIC"
        primary_score = top1["semantic_score"]
    else:
        match_type = "UNMATCHED"
        primary_score = top1["rank_score"]

    # Ambiguity assessment
    is_ambiguous = False
    ambiguity_reason = ""
    if top2 is not None and match_type != "UNMATCHED":
        score_gap = round(top1["rank_score"] - top2["rank_score"], 4)
        if score_gap <= cfg.ambiguity_margin and top2["rank_score"] >= min(
            cfg.fuzzy_match_threshold, cfg.semantic_match_threshold
        ):
            is_ambiguous = True
            ambiguity_reason = (
                f"Candidate ID {top1['question_id']} ({top1['rank_score']:.4f}) and "
                f"ID {top2['question_id']} ({top2['rank_score']:.4f}) are within "
                f"the ambiguity margin ({cfg.ambiguity_margin:.2f})."
            )

    alt_candidates = [
        {
            "question_id": c["question_id"],
            "score": c["rank_score"],
            "fuzzy_score": c["fuzzy_score"],
            "semantic_score": c["semantic_score"],
            "text": c["text"],
        }
        for c in candidates[: cfg.top_k_candidates]
    ]

    if match_type == "UNMATCHED":
        return {
            "leaked_text": chunk,
            "matched_question_id": None,
            "original_text": None,
            "topic": None,
            "match_type": "UNMATCHED",
            "exact_score": 0.0,
            "fuzzy_score": top1["fuzzy_score"],
            "semantic_score": top1["semantic_score"],
            "primary_score": primary_score,
            "word_diff": diff,
            "alternative_candidates": alt_candidates,
            "is_ambiguous": False,
            "ambiguity_reason": "",
            "semantic_backend": index.semantic_backend,
            "explanation": (
                f"UNMATCHED / POTENTIALLY FABRICATED: Best candidate ID {top1['question_id']} "
                f"scored fuzzy={top1['fuzzy_score']:.4f}, semantic={top1['semantic_score']:.4f}, "
                "below configured thresholds."
            ),
            "possible_unmatched_reasons": UNMATCHED_REASONS,
        }

    if match_type == "MODIFIED":
        explanation = (
            f"Modified wording detected against Question ID {top1['question_id']} "
            f"(fuzzy={top1['fuzzy_score']:.4f}, semantic={top1['semantic_score']:.4f}; "
            f"added={len(diff['added_words'])}, removed={len(diff['removed_words'])}, "
            f"replaced={len(diff['replaced_words'])})."
        )
    elif match_type == "FUZZY":
        explanation = (
            f"Fuzzy match with Question ID {top1['question_id']} "
            f"(fuzzy={top1['fuzzy_score']:.4f}, semantic={top1['semantic_score']:.4f}) "
            "indicating minor spelling, spacing, or punctuation differences."
        )
    else:
        explanation = (
            f"Semantic similarity match with Question ID {top1['question_id']} "
            f"(semantic={top1['semantic_score']:.4f}, fuzzy={top1['fuzzy_score']:.4f}, "
            f"backend={index.semantic_backend}). Similarity alone does not prove leak origin."
        )

    return {
        "leaked_text": chunk,
        "matched_question_id": top1["question_id"],
        "original_text": top1["text"],
        "topic": top1["topic"],
        "match_type": match_type,
        "exact_score": 0.0,
        "fuzzy_score": top1["fuzzy_score"],
        "semantic_score": top1["semantic_score"],
        "primary_score": primary_score,
        "word_diff": diff,
        "alternative_candidates": alt_candidates,
        "is_ambiguous": is_ambiguous,
        "ambiguity_reason": ambiguity_reason,
        "semantic_backend": index.semantic_backend,
        "explanation": explanation,
        "possible_unmatched_reasons": [],
    }


def match_document(
    leaked_text: str,
    questions: list[dict],
    index: QuestionBankIndex | None = None,
    config: MatchingConfig = DEFAULT_MATCHING_CONFIG,
    whole_text_threshold: float = 0.50,
) -> dict:
    """Match full leaked_text as one whole unit first; fall back to chunking if below threshold or multi-question."""
    bank_index = index or get_or_build_index(questions, config=config)
    stripped = (leaked_text or "").strip()

    match_mode = "Matched via chunk breakdown"
    chunks: list[str] = []

    if stripped and questions:
        whole_id, whole_score = match_question(
            stripped,
            questions,
            min_score=whole_text_threshold,
            config=config,
        )
        if whole_id is not None and whole_score >= whole_text_threshold:
            candidate_chunks = split_into_chunks(stripped, config=config)
            if len(candidate_chunks) <= 1:
                chunks = [stripped]
                match_mode = "Matched as full question"
            elif len(candidate_chunks) <= 4:
                # Only fall back to chunking if chunks represent >1 distinct question or repeated full copies
                chunk_qid_list = [
                    match_question(c, questions, config=config)[0]
                    for c in candidate_chunks
                ]
                non_none = [q for q in chunk_qid_list if q is not None]
                distinct_qids = set(non_none)
                matched_q = bank_index.questions_by_id.get(whole_id)
                ref_len = len(matched_q["text"]) if matched_q else len(stripped)
                if len(non_none) <= 1 or (len(distinct_qids) == 1 and len(stripped) <= ref_len * 1.35 + 25):
                    chunks = [stripped]
                    match_mode = "Matched as full question"

    if not chunks:
        chunks = split_into_chunks(leaked_text, config=config)

    chunk_results: list[dict] = []
    unique_matched_ids: list[int] = []
    seen_ids: set[int] = set()
    duplicate_ids: list[int] = []

    counts = {
        "EXACT": 0,
        "FUZZY": 0,
        "MODIFIED": 0,
        "SEMANTIC": 0,
        "UNMATCHED": 0,
    }
    ambiguous_results: list[dict] = []

    for chunk in chunks:
        res = match_chunk_detailed(chunk, bank_index, config=config)
        res["match_mode"] = match_mode
        chunk_results.append(res)
        mtype = res["match_type"]
        counts[mtype] = counts.get(mtype, 0) + 1

        if res["is_ambiguous"]:
            ambiguous_results.append(res)

        qid = res["matched_question_id"]
        if qid is not None:
            if qid not in seen_ids:
                seen_ids.add(qid)
                unique_matched_ids.append(qid)
            else:
                duplicate_ids.append(qid)

    # Group matched questions by original question ID and topic (multi-source bank mapping)
    source_groups: dict[int, dict] = {}
    for res in chunk_results:
        qid = res["matched_question_id"]
        if qid is None:
            continue
        if qid not in source_groups:
            source_groups[qid] = {
                "question_id": qid,
                "topic": res["topic"],
                "original_text": res["original_text"],
                "occurrences": 0,
                "match_types": [],
            }
        source_groups[qid]["occurrences"] += 1
        if res["match_type"] not in source_groups[qid]["match_types"]:
            source_groups[qid]["match_types"].append(res["match_type"])

    topics_matched = sorted({g["topic"] for g in source_groups.values() if g["topic"]})

    return {
        "match_mode": match_mode,
        "total_chunks": len(chunks),
        "chunk_results": chunk_results,
        "matched_question_ids": unique_matched_ids,
        "duplicate_question_ids": sorted(set(duplicate_ids)),
        "duplicate_chunk_count": len(duplicate_ids),
        "matched_count": len(unique_matched_ids),
        "unmatched_count": counts["UNMATCHED"],
        "counts_by_type": counts,
        "ambiguous_results": ambiguous_results,
        "source_groups": list(source_groups.values()),
        "topics_matched": topics_matched,
        "semantic_backend": bank_index.semantic_backend,
    }


def match_question(
    leaked_text: str,
    questions: list[dict],
    min_score: float | None = None,
    config: MatchingConfig = DEFAULT_MATCHING_CONFIG,
) -> tuple[int | None, float]:
    """Phase 1 compatible wrapper returning (best_question_id, score) using keyword + TF-IDF."""
    if not questions or not leaked_text or not leaked_text.strip():
        return None, 0.0

    threshold = config.min_similarity_threshold if min_score is None else min_score
    total_weight = config.keyword_weight + config.tfidf_weight
    if total_weight <= 0:
        raise ValueError("keyword_weight + tfidf_weight must be positive.")

    leaked_lower = leaked_text.lower()
    texts = [q["text"] for q in questions]

    vectorizer = TfidfVectorizer(stop_words="english")
    tfidf_matrix = vectorizer.fit_transform([leaked_text] + texts)
    tfidf_scores = cosine_similarity(tfidf_matrix[0:1], tfidf_matrix[1:]).flatten()

    best_id = None
    best_score = -1.0

    for idx, question in enumerate(questions):
        keywords = question.get("keywords", [])
        if keywords:
            matches = sum(1 for kw in keywords if kw.lower() in leaked_lower)
            keyword_score = matches / len(keywords)
        else:
            keyword_score = 0.0

        combined_score = (
            config.keyword_weight * keyword_score
            + config.tfidf_weight * float(tfidf_scores[idx])
        ) / total_weight

        if combined_score > best_score:
            best_score = combined_score
            best_id = question["id"]

    rounded_score = round(best_score, 4)
    if rounded_score < threshold:
        return None, rounded_score

    return best_id, rounded_score


def assess_question_matching_confidence(
    chunk_matches: list,
    config: MatchingConfig = DEFAULT_MATCHING_CONFIG,
) -> dict:
    """Assess question-bank matching confidence independently of centre attribution."""
    if chunk_matches and isinstance(chunk_matches[0], dict):
        matched_scores = [
            r["primary_score"] for r in chunk_matches if r["matched_question_id"] is not None
        ]
    else:
        matched_scores = [score for _, qid, score, _ in chunk_matches if qid is not None]

    total_chunks = len(chunk_matches)

    if not matched_scores:
        return {
            "level": "None",
            "matched_chunks": 0,
            "total_chunks": total_chunks,
            "avg_score": 0.0,
            "max_score": 0.0,
            "threshold_used": config.min_similarity_threshold,
            "explanation": (
                f"No chunks met the configurable matching thresholds "
                f"(fuzzy>={config.fuzzy_match_threshold:.2f}, "
                f"semantic>={config.semantic_match_threshold:.2f})."
            ),
        }

    avg_score = round(sum(matched_scores) / len(matched_scores), 4)
    max_score = round(max(matched_scores), 4)

    if max_score >= config.strong_match_threshold:
        level = "Strong"
    elif max_score >= config.moderate_match_threshold:
        level = "Moderate"
    else:
        level = "Low"

    return {
        "level": level,
        "matched_chunks": len(matched_scores),
        "total_chunks": total_chunks,
        "avg_score": avg_score,
        "max_score": max_score,
        "threshold_used": config.min_similarity_threshold,
        "explanation": (
            f"{len(matched_scores)} of {total_chunks} chunk(s) matched the question bank "
            f"(max score {max_score:.4f}, avg {avg_score:.4f}). "
            "This measures text similarity to the question bank only, not centre attribution."
        ),
    }


if __name__ == "__main__":
    questions_path = Path(__file__).parent / "questions.json"
    with open(questions_path, "r", encoding="utf-8") as f:
        questions_data = json.load(f)

    sample_leaked = (
        "Which law of thermodynamics says entropy in an isolated system never goes down?"
    )
    doc_result = match_document(sample_leaked, questions_data)
    res0 = doc_result["chunk_results"][0]
    print(f"Leaked text : {sample_leaked}")
    print(f"Match type  : {res0['match_type']} -> Question ID {res0['matched_question_id']}")
    print(f"Scores      : fuzzy={res0['fuzzy_score']}, semantic={res0['semantic_score']}")
    print(f"Word diff   : {res0['word_diff']}")
