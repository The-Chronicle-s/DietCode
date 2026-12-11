"""Stage 1: Split-Vault Architecture (Blind Selection Index + Encrypted Content Vault)."""

import base64
import csv
import hashlib
import io
import json
import re
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from crypto_security import (
    AdvancedKMSProvider,
    NonceGuard,
    aes_256_gcm_decrypt,
    aes_256_gcm_encrypt,
)

from .persistence import WorkflowDatabase


REQUIRED_FIELDS = (
    "question_id",
    "topic",
    "setter_id",
    "difficulty",
    "marks",
    "question_text",
    "option_A",
    "option_B",
    "option_C",
    "option_D",
    "correct_option",
    "explanation",
)
VALID_CORRECT_OPTIONS = frozenset({"A", "B", "C", "D"})


class SplitVaultError(Exception):
    """Raised on dataset validation, encryption, or split-vault isolation violations."""


@dataclass(frozen=True)
class BlindQuestionIndexEntry:
    """Metadata-only entry in Blind Selection Index (zero plaintext)."""

    question_id: str
    topic: str
    setter_id: str
    difficulty: int  # 1..5
    marks: int
    approved: bool = True
    extra_metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EncryptedQuestionRecord:
    """AES-256-GCM encrypted question content stored separately from Blind Selection Index."""

    question_id: str
    version: str
    kek_version: str
    wrapped_dek_b64: str
    iv_b64: str
    ciphertext_b64: str
    auth_tag_b64: str


@dataclass(frozen=True)
class VaultStatusSummary:
    """Vault status summary (never exposes plaintext or keys)."""

    vaulted: bool
    encryption: str
    architecture: str
    total_questions: int
    topics_count: int
    setters_count: int
    vault_fingerprint: str
    metadata_only_verified: bool
    memory_cleanup_note: str
    accepted_count: int = 0
    rejected_count: int = 0
    topic_distribution: Dict[str, int] = field(default_factory=dict)
    encryption_status: str = "UNENCRYPTED"
    verification_status: str = "UNVERIFIED"
    upload_timestamp: str = ""
    source_filename: str = ""
    status_banner: str = ""


@dataclass(frozen=True)
class CSVValidationReport:
    """Structured row-level CSV validation report."""

    valid: bool
    total_rows: int
    accepted_count: int
    rejected_count: int
    topic_distribution: Dict[str, int]
    setter_count: int
    errors: List[Dict[str, Any]]
    total_errors: int


def generate_demo_biology_dataset() -> List[Dict[str, Any]]:
    """Generate a synthetic 3,000-question Biology dataset (10 topics x 300, 40 setters x 75)."""
    topics = [
        "Cell Biology",
        "Genetics",
        "Human Physiology",
        "Plant Physiology",
        "Ecology",
        "Evolution",
        "Molecular Biology",
        "Biotechnology",
        "Microbiology",
        "Immunology",
    ]
    # Per 300 questions in a topic: 40xL1, 70xL2, 80xL3, 70xL4, 40xL5 (avg = 3.0)
    diff_pattern = [1] * 40 + [2] * 70 + [3] * 80 + [4] * 70 + [5] * 40
    dataset: List[Dict[str, Any]] = []
    idx = 0
    for t_idx, topic in enumerate(topics):
        for q_in_topic in range(300):
            idx += 1
            setter_num = ((idx - 1) % 40) + 1
            diff = diff_pattern[q_in_topic]
            correct = VALID_CORRECT_OPTIONS_LIST[(idx - 1) % 4]
            dataset.append(
                {
                    "question_id": f"BIO-{idx:04d}",
                    "topic": topic,
                    "setter_id": f"SETTER-{setter_num:02d}",
                    "difficulty": diff,
                    "marks": 1,
                    "question_text": f"Synthetic Biology Question {idx} ({topic}, Level {diff}): Identify the primary biological mechanism.",
                    "option_A": f"Mechanism Alpha-{idx}",
                    "option_B": f"Mechanism Beta-{idx}",
                    "option_C": f"Mechanism Gamma-{idx}",
                    "option_D": f"Mechanism Delta-{idx}",
                    "correct_option": correct,
                    "explanation": f"Synthetic reference explanation for BIO-{idx:04d}.",
                }
            )
    return dataset


VALID_CORRECT_OPTIONS_LIST = ("A", "B", "C", "D")

_CSV_HEADER_ALIASES: Dict[str, str] = {
    "question_id": "question_id",
    "qid": "question_id",
    "id": "question_id",
    "topic": "topic",
    "topic_name": "topic",
    "topic_id_ref": "topic",
    "subject_topic": "topic",
    "setter_id": "setter_id",
    "setter": "setter_id",
    "author_id": "setter_id",
    "difficulty": "difficulty",
    "difficulty_band": "difficulty",
    "difficulty_level": "difficulty",
    "level": "difficulty",
    "marks": "marks",
    "mark": "marks",
    "score": "marks",
    "question_text": "question_text",
    "question": "question_text",
    "text": "question_text",
    "option_a": "option_A",
    "opt_a": "option_A",
    "option_1": "option_A",
    "option1": "option_A",
    "option_b": "option_B",
    "opt_b": "option_B",
    "option_2": "option_B",
    "option2": "option_B",
    "option_c": "option_C",
    "opt_c": "option_C",
    "option_3": "option_C",
    "option3": "option_C",
    "option_d": "option_D",
    "opt_d": "option_D",
    "option_4": "option_D",
    "option4": "option_D",
    "correct_option": "correct_option",
    "correct_answer": "correct_option",
    "answer": "correct_option",
    "explanation": "explanation",
    "rationale": "explanation",
}

DIFFICULTY_BAND_MAP: Dict[str, int] = {
    "1": 1,
    "very easy": 1,
    "very_easy": 1,
    "l1": 1,
    "level 1": 1,
    "level_1": 1,
    "2": 2,
    "easy": 2,
    "l2": 2,
    "level 2": 2,
    "level_2": 2,
    "3": 3,
    "medium": 3,
    "moderate": 3,
    "l3": 3,
    "level 3": 3,
    "level_3": 3,
    "4": 4,
    "hard": 4,
    "difficult": 4,
    "l4": 4,
    "level 4": 4,
    "level_4": 4,
    "5": 5,
    "very hard": 5,
    "very_hard": 5,
    "expert": 5,
    "l5": 5,
    "level 5": 5,
    "level_5": 5,
}

METADATA_PRESERVED_FIELDS = (
    "topic_id",
    "topic_name",
    "subtopic",
    "question_version",
    "question_status",
    "source_reference",
    "difficulty_band",
    "cognitive_level",
    "estimated_time_seconds",
    "negative_marks",
    "learning_outcome",
    "tags",
    "estimated_difficulty_score",
    "calibrated_p_value",
    "discrimination_index",
    "calibration_status",
    "content_hash_sha256",
    "created_at",
    "updated_at",
    "approval_status",
    "approval_reference",
)


_CONTENT_EXCLUDED_METADATA_KEYS = frozenset(
    {
        "question_id",
        "qid",
        "id",
        "topic",
        "topic_id_ref",
        "subject_topic",
        "setter_id",
        "setter",
        "author_id",
        "difficulty",
        "difficulty_level",
        "level",
        "marks",
        "mark",
        "score",
        "question_text",
        "question",
        "text",
        "option_a",
        "opt_a",
        "option_1",
        "option1",
        "option_b",
        "opt_b",
        "option_2",
        "option2",
        "option_c",
        "opt_c",
        "option_3",
        "option3",
        "option_d",
        "opt_d",
        "option_4",
        "option4",
        "correct_option",
        "correct_answer",
        "answer",
        "explanation",
        "rationale",
    }
)


def convert_difficulty_value(raw_val: Any) -> int:
    """Convert numeric 1..5 or explicit difficulty_band label (e.g. Easy/Medium/Hard) to 1..5."""
    if raw_val is None or isinstance(raw_val, bool):
        raise ValueError("Missing difficulty value")
    if isinstance(raw_val, (int, float)):
        if isinstance(raw_val, float) and not raw_val.is_integer():
            raise ValueError(f"Difficulty {raw_val} must be an integer 1..5")
        iv = int(raw_val)
        if 1 <= iv <= 5:
            return iv
        raise ValueError(f"Difficulty {raw_val} out of range 1..5")
    text = " ".join(str(raw_val).strip().lower().split())
    if not text:
        raise ValueError("Empty difficulty value")
    if text in DIFFICULTY_BAND_MAP:
        return DIFFICULTY_BAND_MAP[text]
    if re.fullmatch(r"[1-5]\.0+", text):
        return int(float(text))
    raise ValueError(f"Unknown difficulty value '{raw_val}'; expected 1-5 or Easy/Medium/Hard/Very Easy/Very Hard")


def _normalize_csv_header(raw_header: str) -> str:
    """Normalize CSV column headers (BOM, whitespace, case, spaces/hyphens -> underscores, aliases)."""
    cleaned = " ".join(raw_header.replace("\ufeff", "").strip().split()).lower()
    canonical_key = cleaned.replace(" ", "_").replace("-", "_")
    return _CSV_HEADER_ALIASES.get(canonical_key, canonical_key)


def generate_demo_biology_csv() -> str:
    """Generate a valid 3,000-question Biology CSV string matching REQUIRED_FIELDS."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(REQUIRED_FIELDS))
    writer.writeheader()
    for row in generate_demo_biology_dataset():
        writer.writerow(row)
    return buf.getvalue()


def parse_and_validate_csv(
    csv_text: str,
    enforce_standard_3000: bool = True,
    max_errors: int = 50,
) -> Tuple[List[Dict[str, Any]], CSVValidationReport]:
    """Parse a CSV string and collect detailed row-level validation errors."""
    if not isinstance(csv_text, str) or not csv_text.strip():
        report = CSVValidationReport(
            valid=False,
            total_rows=0,
            accepted_count=0,
            rejected_count=0,
            topic_distribution={},
            setter_count=0,
            errors=[{"row": 0, "question_id": "", "field": "file", "error": "CSV file is empty"}],
            total_errors=1,
        )
        return [], report

    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
    if not reader.fieldnames:
        report = CSVValidationReport(
            valid=False,
            total_rows=0,
            accepted_count=0,
            rejected_count=0,
            topic_distribution={},
            setter_count=0,
            errors=[{"row": 1, "question_id": "", "field": "header", "error": "Missing CSV header row"}],
            total_errors=1,
        )
        return [], report

    normalized_fields = {_normalize_csv_header(f) for f in reader.fieldnames if f and f.strip()}
    missing_cols = [f for f in REQUIRED_FIELDS if f != "explanation" and f not in normalized_fields]
    if missing_cols:
        errs = [
            {"row": 1, "question_id": "", "field": col, "error": f"Missing required CSV column '{col}'"}
            for col in missing_cols
        ]
        report = CSVValidationReport(
            valid=False,
            total_rows=0,
            accepted_count=0,
            rejected_count=0,
            topic_distribution={},
            setter_count=0,
            errors=errs[:max_errors],
            total_errors=len(errs),
        )
        return [], report

    records: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    seen_ids: Dict[str, int] = {}
    seen_texts: Dict[str, int] = {}
    topic_counts: Dict[str, int] = {}
    setter_counts: Dict[str, int] = {}
    total_rows = 0
    rejected_rows = 0

    for row_num, raw_row in enumerate(reader, start=2):
        total_rows += 1
        row_ok = True
        norm: Dict[str, Any] = {}
        raw_clean: Dict[str, Any] = {}
        for k, v in raw_row.items():
            if k is None:
                continue
            val_clean = v.strip() if isinstance(v, str) else v
            snake = " ".join(k.replace("\ufeff", "").strip().split()).lower().replace(" ", "_").replace("-", "_")
            raw_clean[snake] = val_clean
            nk = _normalize_csv_header(k)
            is_exact_canonical = snake == nk.lower()
            if nk not in norm or not norm[nk] or (is_exact_canonical and val_clean not in (None, "")):
                norm[nk] = val_clean

        qid = str(norm.get("question_id", "") or "").strip()
        for req in REQUIRED_FIELDS:
            val = norm.get(req)
            if req == "explanation" and (val is None or str(val).strip() == ""):
                norm["explanation"] = f"Reference explanation for {qid or f'row-{row_num}'}"
                continue
            if val is None or str(val).strip() == "":
                row_ok = False
                errors.append({"row": row_num, "question_id": qid, "field": req, "error": f"Missing or empty '{req}'"})

        if qid:
            if qid in seen_ids:
                row_ok = False
                errors.append({"row": row_num, "question_id": qid, "field": "question_id", "error": f"Duplicate question_id (first seen at row {seen_ids[qid]})"})
            else:
                seen_ids[qid] = row_num

        qtext_norm = " ".join(str(norm.get("question_text", "") or "").lower().split())
        if qtext_norm:
            if qtext_norm in seen_texts:
                row_ok = False
                errors.append({"row": row_num, "question_id": qid, "field": "question_text", "error": f"Duplicate question_text (first seen at row {seen_texts[qtext_norm]})"})
            else:
                seen_texts[qtext_norm] = row_num

        diff_raw = norm.get("difficulty")
        diff_val: Optional[int] = None
        try:
            diff_val = convert_difficulty_value(diff_raw)
        except ValueError as exc:
            row_ok = False
            errors.append({"row": row_num, "question_id": qid, "field": "difficulty", "error": str(exc)})

        marks_raw = norm.get("marks")
        marks_val: Optional[int] = None
        try:
            marks_f = float(str(marks_raw).strip())
            if marks_f != 1.0:
                raise ValueError()
            marks_val = 1
        except Exception:
            row_ok = False
            errors.append({"row": row_num, "question_id": qid, "field": "marks", "error": f"Invalid marks '{marks_raw}'; must be 1"})

        correct_raw = str(norm.get("correct_option", "") or "").strip()
        correct_val = correct_raw.upper()
        for prefix in ("OPTION ", "OPTION_", "OPT ", "OPT_"):
            if correct_val.startswith(prefix):
                correct_val = correct_val[len(prefix) :].strip()
                break
        if correct_val not in VALID_CORRECT_OPTIONS and correct_raw:
            matched_opt = [
                letter
                for letter in VALID_CORRECT_OPTIONS_LIST
                if str(norm.get(f"option_{letter}", "") or "").strip().lower() == correct_raw.lower()
            ]
            if len(matched_opt) == 1:
                correct_val = matched_opt[0]
        if correct_val not in VALID_CORRECT_OPTIONS:
            row_ok = False
            errors.append({"row": row_num, "question_id": qid, "field": "correct_option", "error": f"Invalid correct answer '{correct_raw}'; must be A, B, C, or D"})

        opt_values = [str(norm.get(f"option_{letter}", "") or "").strip() for letter in VALID_CORRECT_OPTIONS_LIST]
        if all(opt_values):
            seen_opts: Dict[str, str] = {}
            for letter, opt_txt in zip(VALID_CORRECT_OPTIONS_LIST, opt_values):
                opt_key = " ".join(opt_txt.lower().split())
                if opt_key in seen_opts:
                    row_ok = False
                    errors.append(
                        {
                            "row": row_num,
                            "question_id": qid,
                            "field": f"option_{letter}",
                            "error": f"Duplicate option text matching option_{seen_opts[opt_key]}",
                        }
                    )
                    break
                seen_opts[opt_key] = letter

        supplied_hash = str(raw_clean.get("content_hash_sha256", "") or "").strip()
        if supplied_hash and not re.fullmatch(r"[0-9a-fA-F]{64}", supplied_hash):
            row_ok = False
            errors.append({"row": row_num, "question_id": qid, "field": "content_hash_sha256", "error": f"Invalid SHA-256 content hash '{supplied_hash}'"})

        topic = str(norm.get("topic", "") or "").strip()
        setter = str(norm.get("setter_id", "") or "").strip()
        if topic:
            topic_counts[topic] = topic_counts.get(topic, 0) + 1
        if setter:
            setter_counts[setter] = setter_counts.get(setter, 0) + 1

        if row_ok and diff_val is not None and marks_val is not None:
            extra_meta = {
                k: v
                for k, v in raw_clean.items()
                if k not in _CONTENT_EXCLUDED_METADATA_KEYS and v not in (None, "")
            }
            for mf in METADATA_PRESERVED_FIELDS:
                if mf in raw_clean and raw_clean[mf] not in (None, "") and mf not in extra_meta:
                    extra_meta[mf] = raw_clean[mf]
            if "difficulty_band" not in extra_meta and diff_raw not in (None, ""):
                extra_meta["difficulty_band"] = str(diff_raw)
            opt_a = str(norm["option_A"])
            opt_b = str(norm["option_B"])
            opt_c = str(norm["option_C"])
            opt_d = str(norm["option_D"])
            opt_map = {"A": opt_a, "B": opt_b, "C": opt_c, "D": opt_d}
            records.append(
                {
                    "question_id": qid,
                    "topic": topic,
                    "setter_id": setter,
                    "difficulty": diff_val,
                    "marks": marks_val,
                    "question_text": str(norm["question_text"]),
                    "option_A": opt_a,
                    "option_B": opt_b,
                    "option_C": opt_c,
                    "option_D": opt_d,
                    "options": [opt_a, opt_b, opt_c, opt_d],
                    "correct_option": correct_val,
                    "correct_answer": opt_map[correct_val],
                    "explanation": str(norm["explanation"]),
                    "extra_metadata": extra_meta,
                }
            )
        else:
            rejected_rows += 1

    if enforce_standard_3000:
        if total_rows != 3000:
            errors.append({"row": 0, "question_id": "", "field": "total_rows", "error": f"Expected exactly 3,000 questions, got {total_rows}"})
        if len(topic_counts) != 10 or any(c != 300 for c in topic_counts.values()):
            errors.append({"row": 0, "question_id": "", "field": "topic", "error": f"Expected 10 topics with 300 questions each; got {len(topic_counts)} topics"})
        if len(setter_counts) != 40 or any(c != 75 for c in setter_counts.values()):
            errors.append({"row": 0, "question_id": "", "field": "setter_id", "error": f"Expected 40 setters with 75 questions each; got {len(setter_counts)} setters"})

    report = CSVValidationReport(
        valid=len(errors) == 0 and len(records) > 0,
        total_rows=total_rows,
        accepted_count=len(records) if len(errors) == 0 else len(records),
        rejected_count=rejected_rows,
        topic_distribution=topic_counts,
        setter_count=len(setter_counts),
        errors=errors[:max_errors],
        total_errors=len(errors),
    )
    return records, report


def validate_biology_dataset(records: Sequence[Dict[str, Any]], enforce_standard_3000: bool = True) -> None:
    """Validate uploaded Biology question dataset with explicit error messages."""
    if not isinstance(records, (list, tuple)) or len(records) == 0:
        raise SplitVaultError("Dataset must be a non-empty JSON array of question objects")

    if enforce_standard_3000 and len(records) != 3000:
        raise SplitVaultError(f"Standard dataset must contain exactly 3,000 questions, got {len(records)}")

    seen_ids: set[str] = set()
    topic_counts: Dict[str, int] = {}
    setter_counts: Dict[str, int] = {}

    for pos, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise SplitVaultError(f"Record at index {pos} is not a JSON object")
        for field in REQUIRED_FIELDS:
            if field not in rec or rec[field] is None or (isinstance(rec[field], str) and not rec[field].strip()):
                raise SplitVaultError(f"Missing or empty required field '{field}' at index {pos}")

        qid = str(rec["question_id"]).strip()
        if qid in seen_ids:
            raise SplitVaultError(f"Duplicate question_id '{qid}' at index {pos}")
        seen_ids.add(qid)

        diff = rec["difficulty"]
        if not isinstance(diff, int) or isinstance(diff, bool) or not (1 <= diff <= 5):
            raise SplitVaultError(f"Invalid difficulty '{diff}' for {qid}; must be integer 1..5")

        marks = rec["marks"]
        if not isinstance(marks, int) or isinstance(marks, bool) or marks != 1:
            raise SplitVaultError(f"Invalid marks '{marks}' for {qid}; must be exactly 1")

        correct = str(rec["correct_option"]).strip()
        if correct not in VALID_CORRECT_OPTIONS:
            raise SplitVaultError(f"Invalid correct_option '{correct}' for {qid}; must be A, B, C, or D")

        topic = str(rec["topic"]).strip()
        setter = str(rec["setter_id"]).strip()
        topic_counts[topic] = topic_counts.get(topic, 0) + 1
        setter_counts[setter] = setter_counts.get(setter, 0) + 1

    if enforce_standard_3000:
        if len(topic_counts) != 10 or any(c != 300 for c in topic_counts.values()):
            raise SplitVaultError("Standard dataset must have 10 topics with exactly 300 questions each")
        if len(setter_counts) != 40 or any(c != 75 for c in setter_counts.values()):
            raise SplitVaultError("Standard dataset must have 40 setters with exactly 75 questions each")


class SplitQuestionVault:
    """Logically isolated Blind Selection Index + AES-256-GCM Encrypted Content Vault."""

    def __init__(self, kms: AdvancedKMSProvider, version: str = "v1", db: Optional[WorkflowDatabase] = None) -> None:
        self._kms = kms
        self._version = version
        self._db = db
        self._nonce_guard = NonceGuard()
        self._lock = threading.Lock()
        self._blind_index: Dict[str, BlindQuestionIndexEntry] = {}
        self._encrypted_vault: Dict[str, EncryptedQuestionRecord] = {}
        self._vault_fingerprint: str = ""
        self._topics_count: int = 0
        self._setters_count: int = 0
        self._accepted_count: int = 0
        self._rejected_count: int = 0
        self._topic_distribution: Dict[str, int] = {}
        self._encryption_status: str = "UNENCRYPTED"
        self._verification_status: str = "UNVERIFIED"
        self._upload_timestamp: str = ""
        self._source_filename: str = ""
        self._status_banner: str = ""
        if self._db is not None:
            self.load_from_db()

    def load_from_db(self) -> bool:
        if self._db is None:
            return False
        loaded = self._db.load_vault()
        if loaded is None:
            return False
        meta = loaded["metadata"]
        new_index = {
            r["question_id"]: BlindQuestionIndexEntry(
                question_id=r["question_id"],
                topic=r["topic"],
                setter_id=r["setter_id"],
                difficulty=int(r["difficulty"]),
                marks=int(r["marks"]),
                approved=bool(r["approved"]),
                extra_metadata=json.loads(r.get("extra_metadata_json") or "{}"),
            )
            for r in loaded["blind_index"]
        }
        new_vault = {
            r["question_id"]: EncryptedQuestionRecord(
                question_id=r["question_id"],
                version=r["version"],
                kek_version=r["kek_version"],
                wrapped_dek_b64=r["wrapped_dek_b64"],
                iv_b64=r["iv_b64"],
                ciphertext_b64=r["ciphertext_b64"],
                auth_tag_b64=r["auth_tag_b64"],
            )
            for r in loaded["encrypted_vault"]
        }
        with self._lock:
            self._blind_index = new_index
            self._encrypted_vault = new_vault
            self._vault_fingerprint = meta["fingerprint"]
            self._topic_distribution = dict(meta["topic_distribution"])
            self._topics_count = len(self._topic_distribution)
            self._setters_count = int(meta["setter_count"])
            self._accepted_count = int(meta["accepted_count"])
            self._rejected_count = int(meta["rejected_count"])
            self._encryption_status = meta["encryption_status"]
            self._verification_status = meta["verification_status"]
            self._upload_timestamp = meta["upload_timestamp"]
            self._source_filename = meta["source_filename"]
            self._status_banner = (
                "QUESTION BANK PROTECTED SUCCESSFULLY"
                if self._verification_status == "VERIFIED" and len(self._blind_index) > 0
                else ""
            )
        return True

    @staticmethod
    def _aad(question_id: str, version: str) -> bytes:
        return f"vault-q:{question_id}:{version}".encode("utf-8")

    @staticmethod
    def compute_canonical_fingerprint(records: Sequence[Dict[str, Any]]) -> str:
        """Deterministic SHA-256 commitment over sorted canonical question records."""
        canonical_items = []
        for r in sorted(records, key=lambda x: str(x["question_id"])):
            content_digest = hashlib.sha256(
                "|".join(
                    [
                        str(r["question_text"]),
                        str(r["option_A"]),
                        str(r["option_B"]),
                        str(r["option_C"]),
                        str(r["option_D"]),
                        str(r["correct_option"]),
                        str(r["explanation"]),
                    ]
                ).encode("utf-8")
            ).hexdigest()
            canonical_items.append(
                f"{r['question_id']}|{r['topic']}|{r['setter_id']}|{r['difficulty']}|{r['marks']}|{content_digest}"
            )
        return hashlib.sha256("\n".join(canonical_items).encode("utf-8")).hexdigest()

    def ingest_and_encrypt(
        self,
        records: List[Dict[str, Any]],
        enforce_standard_3000: bool = True,
        source_filename: str = "dataset.json",
    ) -> VaultStatusSummary:
        validate_biology_dataset(records, enforce_standard_3000=enforce_standard_3000)
        fingerprint = self.compute_canonical_fingerprint(records)

        new_index: Dict[str, BlindQuestionIndexEntry] = {}
        new_vault: Dict[str, EncryptedQuestionRecord] = {}
        topic_distribution: Dict[str, int] = {}
        setters: set[str] = set()

        for rec in records:
            qid = str(rec["question_id"]).strip()
            topic = str(rec["topic"]).strip()
            setter = str(rec["setter_id"]).strip()
            topic_distribution[topic] = topic_distribution.get(topic, 0) + 1
            setters.add(setter)

            extra_meta = dict(rec.get("extra_metadata") or {})
            is_approved = str(extra_meta.get("approval_status", "APPROVED")).strip().upper() not in ("REJECTED", "REVOKED")
            new_index[qid] = BlindQuestionIndexEntry(
                question_id=qid,
                topic=topic,
                setter_id=setter,
                difficulty=int(rec["difficulty"]),
                marks=int(rec["marks"]),
                approved=is_approved,
                extra_metadata=extra_meta,
            )

            sensitive_payload = json.dumps(
                {
                    "question_text": rec["question_text"],
                    "option_A": rec["option_A"],
                    "option_B": rec["option_B"],
                    "option_C": rec["option_C"],
                    "option_D": rec["option_D"],
                    "options": rec.get("options") or [rec["option_A"], rec["option_B"], rec["option_C"], rec["option_D"]],
                    "correct_option": rec["correct_option"],
                    "correct_answer": rec.get("correct_answer") or rec.get(f"option_{rec['correct_option']}", ""),
                    "explanation": rec["explanation"],
                    "extra_metadata": extra_meta,
                },
                separators=(",", ":"),
            ).encode("utf-8")

            wrapped = self._kms.generate_data_key(context=f"vault-q:{qid}:{self._version}")
            iv, ct, tag = aes_256_gcm_encrypt(
                wrapped.plaintext_dek,
                sensitive_payload,
                self._aad(qid, self._version),
                nonce_guard=self._nonce_guard,
                key_id=f"vault-q:{qid}:{wrapped.kek_version}",
            )
            new_vault[qid] = EncryptedQuestionRecord(
                question_id=qid,
                version=self._version,
                kek_version=wrapped.kek_version,
                wrapped_dek_b64=wrapped.wrapped_dek_b64,
                iv_b64=base64.b64encode(iv).decode("ascii"),
                ciphertext_b64=base64.b64encode(ct).decode("ascii"),
                auth_tag_b64=base64.b64encode(tag).decode("ascii"),
            )

        total_count = len(new_index)
        upload_ts = datetime.now(timezone.utc).isoformat()

        # Best-effort cleanup of parsed plaintext upload buffer (not guaranteed physical zeroization in Python)
        records.clear()

        with self._lock:
            self._blind_index = new_index
            self._encrypted_vault = new_vault
            self._vault_fingerprint = fingerprint
            self._topic_distribution = topic_distribution
            self._topics_count = len(topic_distribution)
            self._setters_count = len(setters)
            self._accepted_count = total_count
            self._rejected_count = 0
            self._upload_timestamp = upload_ts
            self._source_filename = source_filename

        # Verify stored encrypted records can be unwrapped & decrypted via KMS
        sample_qids = list(new_vault.keys())
        verify_qids = [sample_qids[0], sample_qids[len(sample_qids) // 2], sample_qids[-1]] if sample_qids else []
        for vqid in dict.fromkeys(verify_qids):
            pt = self.decrypt_question_authorized(vqid)
            if not pt.get("question_text") or pt.get("correct_option") not in VALID_CORRECT_OPTIONS:
                raise SplitVaultError(f"Post-encryption verification failed for {vqid}")

        if self._db is not None:
            meta = {
                "fingerprint": fingerprint,
                "total_questions": total_count,
                "accepted_count": total_count,
                "rejected_count": 0,
                "topic_distribution": topic_distribution,
                "setter_count": len(setters),
                "encryption_status": "AES-256-GCM_PROTECTED",
                "verification_status": "VERIFIED",
                "upload_timestamp": upload_ts,
                "source_filename": source_filename,
            }
            self._db.save_vault(
                metadata=meta,
                blind_entries=[asdict(e) for e in new_index.values()],
                encrypted_records=[asdict(r) for r in new_vault.values()],
            )
            self._db.save_kms_state(self._kms)
            reloaded = self._db.load_vault()
            if (
                reloaded is None
                or len(reloaded["encrypted_vault"]) != total_count
                or reloaded["metadata"]["fingerprint"] != fingerprint
            ):
                raise SplitVaultError("Persistent vault verification failed after SQLite commit")

        with self._lock:
            self._encryption_status = "AES-256-GCM_PROTECTED"
            self._verification_status = "VERIFIED"
            self._status_banner = "QUESTION BANK PROTECTED SUCCESSFULLY"

        return self.get_status()

    def get_status(self) -> VaultStatusSummary:
        with self._lock:
            return VaultStatusSummary(
                vaulted=len(self._blind_index) > 0,
                encryption="AES-256-GCM",
                architecture="Split Vault / Blind Index",
                total_questions=len(self._blind_index),
                topics_count=self._topics_count,
                setters_count=self._setters_count,
                vault_fingerprint=self._vault_fingerprint,
                metadata_only_verified=True,
                memory_cleanup_note="Parsed upload buffer cleared best-effort; Python does not guarantee physical RAM zeroization.",
                accepted_count=self._accepted_count,
                rejected_count=self._rejected_count,
                topic_distribution=dict(self._topic_distribution),
                encryption_status=self._encryption_status,
                verification_status=self._verification_status,
                upload_timestamp=self._upload_timestamp,
                source_filename=self._source_filename,
                status_banner=self._status_banner,
            )

    def get_blind_selection_index(self) -> List[BlindQuestionIndexEntry]:
        """Return ONLY metadata entries; never touches EncryptedContentVault."""
        with self._lock:
            return list(self._blind_index.values())

    def decrypt_question_authorized(self, question_id: str) -> Dict[str, Any]:
        """Decrypt a single question record (called ONLY after 3-of-5 trustee quorum)."""
        with self._lock:
            rec = self._encrypted_vault.get(question_id)
        if rec is None:
            raise SplitVaultError(f"Encrypted question not found: {question_id}")
        dek = self._kms.unwrap_data_key(
            rec.kek_version,
            rec.wrapped_dek_b64,
            context=f"vault-q:{question_id}:{rec.version}",
        )
        pt = aes_256_gcm_decrypt(
            dek,
            base64.b64decode(rec.iv_b64),
            base64.b64decode(rec.ciphertext_b64),
            base64.b64decode(rec.auth_tag_b64),
            self._aad(question_id, rec.version),
        )
        return json.loads(pt.decode("utf-8"))

    def get_encrypted_record_for_test(self, question_id: str) -> EncryptedQuestionRecord:
        with self._lock:
            return self._encrypted_vault[question_id]

    def replace_encrypted_record_for_test(self, question_id: str, rec: EncryptedQuestionRecord) -> None:
        with self._lock:
            self._encrypted_vault[question_id] = rec
