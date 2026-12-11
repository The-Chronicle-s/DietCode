# Ghost Paper — Module 8: Leak Investigation & Forensic Analysis

## 1. Multi-Layer Forensic Detection Architecture

`ForensicMatcher` ([matcher.py](file:///Users/punithm/desktop/HACK/leak_forensics/matcher.py)) analyses uploaded leak text across six stages without treating similarity scores as proof of guilt:

1. **Exact Matching (`EXACT`)**: Normalizes text (lowercase, punctuation/whitespace normalization) and compares SHA-256 digests (`text_similarity = 1.0`).
2. **Edited-Wording Detection (`EDITED_WORDING`)**: Combines `difflib.SequenceMatcher` and token Jaccard similarity (`edited_threshold = 0.72`) to detect reordered, inserted, deleted, or ~10%-modified wording.
3. **Lightweight Semantic Matching (`SEMANTIC_APPROXIMATE`)**: Uses canonical synonym normalization + 4-gram cosine similarity (`semantic_threshold = 0.55`). Kept strictly separate from exact matches and never treated as proof of a leak on its own.
4. **Mixed-Paper Attribution**: Greedy set-cover over Module 7 `GeneratedPaper` compositions, attributing up to **3** candidate source papers with matched question IDs, exact/approximate counts, and contribution ratios.
5. **Fabrication / Unmatched Analysis (`UNMATCHED`)**: Items below thresholds are labelled *unmatched / potentially fabricated* rather than definitively fabricated.
6. **Setter-Memory Investigation**: `investigate_setter_memory` compares remembered content against a setter's owned records while explicitly noting that similarity or access history is not proof of leaking.

## 2. Evidence Integrity, RBAC & Privacy

- `ForensicInvestigationEngine` ([engine.py](file:///Users/punithm/desktop/HACK/leak_forensics/engine.py)) restricts upload, analysis, and report access to `AUDITOR` or MFA-verified `ADMIN` roles via Module 2's `AccessController`.
- Uploads are validated for allowed extensions (`.txt`, `.json`, `.csv`), UTF-8 text, size (`<= 2 MiB`), and path traversal rejection.
- Original uploaded bytes are preserved immutably with a SHA-256 digest and an Ed25519 signature via Module 4's `AdvancedKMSProvider`; `verify_evidence_integrity` detects any modification.
- Custody events are logged via Module 1's `SecurityGateway.logger` (without leaked question text or secrets) and forwarded to Module 6's `AlertAndEvidenceManager`.

## 3. Production Limitations

- Lightweight synonym/n-gram semantic matching is a deterministic heuristic for local operation; production deployments with high paraphrase volume may optionally plug in a vetted local sentence-embedding model while keeping semantic scores strictly advisory.
- Similarity scores are investigative indicators, not statistically calibrated probabilities of guilt, and never automatically accuse or punish any individual.
