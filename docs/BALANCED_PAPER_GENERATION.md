# Ghost Paper — Balanced Paper Generation & Option Permutation

## 1. Metadata-Only Generation ([generator.py](file:///Users/punithm/desktop/HACK/secure_workflow/generator.py))
- `BalancedPaperGenerator` operates exclusively on `BlindSelectionIndex` metadata using `SeededHMACRandom(derived_seed)`.
- **Fixed Constraints**: 90 unique questions per paper, 9 per topic across 10 topics, `<= 6` per setter, 1 mark/question (90 marks total), and exact difficulty quota `{1: 1, 2: 2, 3: 3, 4: 2, 5: 1}` per topic (identical average difficulty `3.0` across all 500 centres).
- **Uniqueness & Overlap**: Prioritizes least-used eligible questions to minimize pairwise overlap while enforcing all constraints, measuring `unique_paper_count`, `min_pairwise_overlap`, `avg_pairwise_overlap`, and `max_pairwise_overlap`.
- **Option Permutation (`OptionPermutator`)**: Uses a separate server-only HMAC-SHA256 key (`centre_id | paper_id | question_id | session_id | seed_digest`) to deterministically permute options A–D while preserving `correct_option`.
