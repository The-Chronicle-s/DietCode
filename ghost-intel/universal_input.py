import csv
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import re
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB anti-zip-bomb guard
MAX_ARCHIVE_ENTRIES = 2000

SUPPORTED_DOCUMENT_TYPES = {"PDF", "DOCX", "PNG", "JPG", "TXT"}
SUPPORTED_DATASET_TYPES = {"JSON", "CSV", "XLSX"}


@dataclass
class FileInspectionResult:
    """Content-based inspection report for any uploaded file."""

    filename: str
    extension: str
    detected_type: str
    mime_hint: str
    encoding: str | None
    size_bytes: int
    sha256: str
    is_empty: bool
    is_corrupted: bool
    extension_mismatch: bool
    needs_ocr_hint: bool
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class FieldMapping:
    """Single field mapping decision produced by schema inference."""

    original_field: str
    canonical_field: str
    detected_type: str
    expected_type: str
    confidence: str  # HIGH | MEDIUM | LOW
    action: str  # exact | normalized | recovered | ambiguous | unmapped


@dataclass
class StructuredInputError:
    """Actionable error description without exposing raw Python tracebacks."""

    category: str
    file: str
    record: str
    field: str
    expected: str
    reason: str
    recoverable: bool
    suggested_action: str


@dataclass
class SchemaAdaptationResult:
    """Outcome of schema inference, normalization, and validation."""

    category: str
    status: str  # Ready | Ready with warnings | Needs confirmation | Invalid | Unsupported
    original_records: Any
    normalized_data: Any
    record_count: int
    mappings: list[FieldMapping] = field(default_factory=list)
    missing_mandatory: list[str] = field(default_factory=list)
    unknown_fields: list[str] = field(default_factory=list)
    errors: list[StructuredInputError] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ambiguous_suggestions: list[dict[str, str]] = field(default_factory=list)


def check_zip_safety(file_bytes: bytes) -> tuple[list[str], str | None]:
    """Inspect a ZIP archive safely against zip-bomb size/entry limits without extracting to disk."""
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                return [], f"Archive contains too many entries ({len(infos)} > {MAX_ARCHIVE_ENTRIES})."
            total_uncompressed = sum(max(0, info.file_size) for info in infos)
            if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                return [], (
                    f"Archive uncompressed size ({total_uncompressed} bytes) exceeds "
                    f"safety limit ({MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes)."
                )
            return [info.filename for info in infos], None
    except zipfile.BadZipFile as exc:
        return [], f"Corrupted ZIP/OOXML archive: {exc}"


def inspect_uploaded_file(filename: str, file_bytes: bytes) -> FileInspectionResult:
    """Identify true file format from magic bytes and structure rather than trusting extension."""
    safe_name = Path(filename or "uploaded_file").name or "uploaded_file"
    ext = Path(safe_name).suffix.lower()
    size = len(file_bytes)
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()

    if size == 0:
        return FileInspectionResult(
            filename=safe_name,
            extension=ext,
            detected_type="EMPTY",
            mime_hint="application/octet-stream",
            encoding=None,
            size_bytes=0,
            sha256=sha256_hash,
            is_empty=True,
            is_corrupted=False,
            extension_mismatch=False,
            needs_ocr_hint=False,
            errors=["Uploaded file is empty (0 bytes)."],
        )

    if size > MAX_UPLOAD_BYTES:
        return FileInspectionResult(
            filename=safe_name,
            extension=ext,
            detected_type="OVERSIZED",
            mime_hint="application/octet-stream",
            encoding=None,
            size_bytes=size,
            sha256=sha256_hash,
            is_empty=False,
            is_corrupted=False,
            extension_mismatch=False,
            needs_ocr_hint=False,
            errors=[f"File size ({size} bytes) exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB safety limit."],
        )

    warnings: list[str] = []
    errors: list[str] = []
    detected = "UNKNOWN"
    mime_hint = "application/octet-stream"
    encoding: str | None = None
    is_corrupted = False
    needs_ocr = False

    head = file_bytes[:16]
    if file_bytes.lstrip()[:5] == b"%PDF-":
        detected = "PDF"
        mime_hint = "application/pdf"
    elif head.startswith(b"\x89PNG\r\n\x1a\n"):
        detected = "PNG"
        mime_hint = "image/png"
        needs_ocr = True
    elif head.startswith(b"\xff\xd8\xff"):
        detected = "JPG"
        mime_hint = "image/jpeg"
        needs_ocr = True
    elif head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        names, zip_err = check_zip_safety(file_bytes)
        if zip_err:
            detected = "CORRUPTED_ARCHIVE"
            is_corrupted = True
            errors.append(zip_err)
        elif "word/document.xml" in names:
            detected = "DOCX"
            mime_hint = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        elif "xl/workbook.xml" in names:
            detected = "XLSX"
            mime_hint = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        else:
            detected = "ZIP"
            mime_hint = "application/zip"
    else:
        # Try text / JSON / CSV decoding
        decoded = None
        for enc in ("utf-8-sig", "utf-8", "latin-1"):
            try:
                decoded = file_bytes.decode(enc)
                encoding = enc
                break
            except UnicodeDecodeError:
                continue

        if decoded is None or "\x00" in decoded[:1024]:
            detected = "BINARY"
            if ext in {".pdf", ".docx", ".png", ".jpg", ".jpeg", ".json", ".txt", ".csv", ".xlsx"}:
                is_corrupted = True
                errors.append(f"File content does not match a valid {ext} structure and is unreadable binary.")
        else:
            stripped = decoded.lstrip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    json.loads(decoded)
                    detected = "JSON"
                    mime_hint = "application/json"
                except json.JSONDecodeError:
                    detected = "MALFORMED_JSON" if ext == ".json" else "TXT"
                    if ext == ".json":
                        is_corrupted = True
                        errors.append("File appears to be JSON but has syntax errors.")
                    mime_hint = "text/plain"
            elif ext == ".csv" or ("," in decoded.splitlines()[0] and len(decoded.splitlines()) >= 2):
                detected = "CSV" if ext == ".csv" else "TXT"
                mime_hint = "text/csv" if detected == "CSV" else "text/plain"
            else:
                detected = "TXT"
                mime_hint = "text/plain"

    expected_map = {
        ".pdf": "PDF",
        ".docx": "DOCX",
        ".png": "PNG",
        ".jpg": "JPG",
        ".jpeg": "JPG",
        ".txt": "TXT",
        ".json": "JSON",
        ".csv": "CSV",
        ".xlsx": "XLSX",
    }
    expected = expected_map.get(ext)
    mismatch = bool(expected and detected not in (expected, "EMPTY", "OVERSIZED") and not is_corrupted)
    if mismatch:
        warnings.append(
            f"Extension '{ext}' disagrees with detected content type '{detected}'."
        )

    return FileInspectionResult(
        filename=safe_name,
        extension=ext,
        detected_type=detected,
        mime_hint=mime_hint,
        encoding=encoding,
        size_bytes=size,
        sha256=sha256_hash,
        is_empty=False,
        is_corrupted=is_corrupted,
        extension_mismatch=mismatch,
        needs_ocr_hint=needs_ocr,
        warnings=warnings,
        errors=errors,
    )


def parse_csv_records(file_bytes: bytes) -> list[dict[str, Any]]:
    """Parse UTF-8/UTF-8-SIG CSV bytes into a list of stripped row dictionaries."""
    text = file_bytes.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row.")
    rows: list[dict[str, Any]] = []
    for row in reader:
        cleaned = {str(k).strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k is not None}
        if any(val not in (None, "") for val in cleaned.values()):
            rows.append(cleaned)
    return rows


def parse_xlsx_records(file_bytes: bytes) -> list[dict[str, Any]]:
    """Safely parse the first worksheet of an XLSX file into row dictionaries using stdlib XML."""
    _, zip_err = check_zip_safety(file_bytes)
    if zip_err:
        raise ValueError(zip_err)

    with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
        names = set(zf.namelist())
        if "xl/workbook.xml" not in names:
            raise ValueError("Invalid XLSX archive: missing 'xl/workbook.xml'.")

        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            ns_ss = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            for si in ss_root.findall("m:si", ns_ss):
                shared_strings.append("".join(t.text or "" for t in si.findall(".//m:t", ns_ss)))

        sheet_candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
        if not sheet_candidates:
            raise ValueError("XLSX archive contains no worksheet XML.")

        ws_root = ET.fromstring(zf.read(sheet_candidates[0]))
        ns_ws = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}

        def _col_index(cell_ref: str) -> int:
            letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
            idx = 0
            for ch in letters:
                idx = idx * 26 + (ord(ch) - ord("A") + 1)
            return max(0, idx - 1)

        table_rows: list[list[str]] = []
        for row_el in ws_root.findall(".//m:sheetData/m:row", ns_ws):
            row_vals: dict[int, str] = {}
            max_col = -1
            for c_el in row_el.findall("m:c", ns_ws):
                ref = c_el.attrib.get("r", "A1")
                c_idx = _col_index(ref)
                max_col = max(max_col, c_idx)
                c_type = c_el.attrib.get("t", "")
                val = ""
                if c_type == "inlineStr":
                    val = "".join(t.text or "" for t in c_el.findall(".//m:t", ns_ws))
                else:
                    v_el = c_el.find("m:v", ns_ws)
                    if v_el is not None and v_el.text is not None:
                        if c_type == "s" and v_el.text.isdigit():
                            s_idx = int(v_el.text)
                            val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                        else:
                            val = v_el.text
                row_vals[c_idx] = val.strip()
            if max_col >= 0:
                table_rows.append([row_vals.get(i, "") for i in range(max_col + 1)])

    if len(table_rows) < 2:
        raise ValueError("XLSX worksheet must include a header row and at least one data row.")
    headers = [h.strip() for h in table_rows[0]]
    records: list[dict[str, Any]] = []
    for raw_r in table_rows[1:]:
        rec = {headers[i]: (raw_r[i] if i < len(raw_r) else "") for i in range(len(headers)) if headers[i]}
        if any(v != "" for v in rec.values()):
            records.append(rec)
    return records


def _coerce_question_id(val: Any) -> int | str | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        # Preserve leading zeros (e.g., "001") as string, otherwise parse pure integers
        if s.isdigit() and (len(s) == 1 or not s.startswith("0")):
            return int(s)
        return s
    return None


def _normalize_options(raw_opts: Any) -> tuple[list[str] | None, str | None]:
    """Normalize supported option formats (list, A-D dict, a-d dict, 1-4 dict) into a list."""
    if isinstance(raw_opts, list):
        return [str(x) for x in raw_opts], None
    if isinstance(raw_opts, dict) and raw_opts:
        keys = [str(k).strip() for k in raw_opts.keys()]
        upper_keys = {k.upper(): k for k in keys}
        if all(k in {"A", "B", "C", "D", "E", "F"} for k in upper_keys):
            ordered = [str(raw_opts[upper_keys[letter]]) for letter in sorted(upper_keys)]
            return ordered, f"Converted option dict ({', '.join(sorted(upper_keys))}) to ordered list"
        if all(k.isdigit() for k in keys):
            ordered = [str(raw_opts[k]) for k in sorted(keys, key=int)]
            return ordered, "Converted numbered option dict to ordered list"
        return None, f"Ambiguous option object keys: {keys}"
    if isinstance(raw_opts, str) and "|" in raw_opts:
        parts = [p.strip() for p in raw_opts.split("|") if p.strip()]
        if parts:
            return parts, "Split pipe-delimited options string into list"
    return None, "Expected list or A-D/1-4 option object"


def _normalize_timestamp(val: Any) -> tuple[str | None, bool]:
    """Parse supported timestamp formats into ISO-8601 without inventing missing timestamps."""
    if val is None:
        return None, False
    if not isinstance(val, str) or not val.strip():
        return None, False
    raw = val.strip()
    iso_candidate = raw.replace("Z", "+00:00")
    try:
        datetime.fromisoformat(iso_candidate)
        return raw, False
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d", "%d-%m-%Y %H:%M:%S"):
        try:
            dt = datetime.strptime(raw, fmt)
            return dt.isoformat(), True
        except ValueError:
            continue
    return None, False


def _normalize_set_type(val: Any) -> tuple[str | None, bool]:
    if not isinstance(val, str):
        return None, False
    cleaned = re.sub(r"[\s_\-]+", "", val.strip().upper())
    if cleaned in {"A", "SETA"}:
        return "A", val.strip() != "A"
    if cleaned in {"B", "SETB"}:
        return "B", val.strip() != "B"
    return None, False


def adapt_questions_data(
    raw_data: Any,
    source_name: str = "questions.json",
    confirm_medium: bool = False,
) -> SchemaAdaptationResult:
    """Inspect and normalize question bank variations into the canonical GHOST INTEL list schema."""
    mappings: list[FieldMapping] = []
    warnings: list[str] = []
    errors: list[StructuredInputError] = []
    ambiguous: list[dict[str, str]] = []
    unknown_fields: set[str] = set()

    items: list[tuple[str, dict]] = []
    if isinstance(raw_data, list):
        for idx, item in enumerate(raw_data):
            if not isinstance(item, dict):
                errors.append(StructuredInputError("SCHEMA", source_name, f"index {idx}", "*", "object", "Question entry must be a JSON object.", False, "Provide an object with id, text, keywords, options."))
                continue
            items.append((f"index {idx}", item))
    elif isinstance(raw_data, dict):
        if "questions" in raw_data and isinstance(raw_data["questions"], list):
            mappings.append(FieldMapping("questions", "<root list>", "list", "list", "HIGH", "normalized"))
            for idx, item in enumerate(raw_data["questions"]):
                if isinstance(item, dict):
                    items.append((f"questions[{idx}]", item))
                else:
                    errors.append(StructuredInputError("SCHEMA", source_name, f"questions[{idx}]", "*", "object", "Question entry must be an object.", False, "Provide question objects."))
        elif raw_data and all(isinstance(v, dict) for v in raw_data.values()):
            mappings.append(FieldMapping("<object keys>", "id", "dict", "list", "HIGH", "normalized"))
            for k, v in raw_data.items():
                copied = dict(v)
                if "id" not in copied and "question_id" not in copied and "questionId" not in copied:
                    copied["id"] = k
                items.append((f"key {k!r}", copied))
        else:
            errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "list or ID-keyed object", "Unrecognized questions container structure.", False, "Provide a non-empty list of question objects."))
    else:
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "list", f"Got {type(raw_data).__name__} instead of list.", False, "Upload a JSON list of question objects."))

    if not items and not errors:
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "non-empty list", "Questions dataset is empty.", False, "Include at least one question record."))

    id_aliases = ("id", "question_id", "questionId", "qid")
    text_aliases = ("text", "question_text", "question", "prompt", "stem")
    kw_aliases = ("keywords", "tags", "key_terms")
    opt_aliases = ("options", "answer_options", "choices")
    topic_aliases = ("topic", "topic_name", "subject")
    medium_text_aliases = ("body", "content")
    medium_opt_aliases = ("answers",)
    known_all = set(id_aliases + text_aliases + kw_aliases + opt_aliases + topic_aliases + ("setter", "correct_answer", "answer"))

    normalized: list[dict[str, Any]] = []
    seen_ids: set[Any] = set()
    seen_mappings: set[tuple[str, str]] = set()

    def _rec_map(orig: str, canon: str, val: Any, exp: str, conf: str, act: str):
        if (orig, canon) not in seen_mappings:
            seen_mappings.add((orig, canon))
            mappings.append(FieldMapping(orig, canon, type(val).__name__, exp, conf, act))

    for rec_label, item in items:
        raw_id = next((item[k] for k in id_aliases if k in item), None)
        id_key = next((k for k in id_aliases if k in item), None)
        qid = _coerce_question_id(raw_id)
        if id_key and qid is not None:
            _rec_map(id_key, "id", raw_id, "int|str", "HIGH", "exact" if id_key == "id" else "normalized")
        else:
            errors.append(StructuredInputError("SCHEMA", source_name, rec_label, "id", "int or non-empty string", "Missing or invalid question ID.", False, "Provide 'id' or 'question_id'."))
            continue

        if qid in seen_ids:
            errors.append(StructuredInputError("SEMANTIC", source_name, rec_label, "id", "unique ID", f"Duplicate question ID {qid!r}.", False, "Ensure every question has a unique ID."))
            continue
        seen_ids.add(qid)

        text_key = next((k for k in text_aliases if k in item and isinstance(item[k], str) and item[k].strip()), None)
        if not text_key:
            med_key = next((k for k in medium_text_aliases if k in item and isinstance(item[k], str) and item[k].strip()), None)
            if med_key:
                if confirm_medium:
                    text_key = med_key
                    _rec_map(med_key, "text", item[med_key], "str", "MEDIUM", "normalized")
                else:
                    _rec_map(med_key, "text", item[med_key], "str", "MEDIUM", "ambiguous")
                    ambiguous.append({"field": med_key, "suggested": "text", "reason": f"Field '{med_key}' may represent question 'text'."})
                    continue
            else:
                errors.append(StructuredInputError("SCHEMA", source_name, rec_label, "text", "non-empty string", "Missing question text.", False, "Provide 'text' or 'question_text'."))
                continue
        else:
            _rec_map(text_key, "text", item[text_key], "str", "HIGH", "exact" if text_key == "text" else "normalized")

        kw_key = next((k for k in kw_aliases if k in item), None)
        if kw_key is not None:
            raw_kw = item[kw_key]
            if isinstance(raw_kw, list):
                kw_list = [str(x).strip() for x in raw_kw if str(x).strip()]
                _rec_map(kw_key, "keywords", raw_kw, "list[str]", "HIGH", "exact" if kw_key == "keywords" else "normalized")
            elif isinstance(raw_kw, str):
                kw_list = [p.strip() for p in raw_kw.split(",") if p.strip()]
                _rec_map(kw_key, "keywords", raw_kw, "list[str]", "HIGH", "recovered")
            else:
                errors.append(StructuredInputError("SCHEMA", source_name, rec_label, kw_key, "list[str]", "Keywords must be a list or comma-separated string.", False, "Provide a list of keyword strings."))
                continue
        else:
            kw_list = []
            warnings.append(f"{rec_label}: missing 'keywords'; defaulted to empty list.")

        opt_key = next((k for k in opt_aliases if k in item), None)
        if opt_key is None:
            med_opt = next((k for k in medium_opt_aliases if k in item), None)
            if med_opt:
                if confirm_medium:
                    opt_key = med_opt
                else:
                    _rec_map(med_opt, "options", item[med_opt], "list[str]", "MEDIUM", "ambiguous")
                    ambiguous.append({"field": med_opt, "suggested": "options", "reason": f"Field '{med_opt}' may represent answer 'options'."})
                    continue
        if opt_key is not None:
            norm_opts, opt_note = _normalize_options(item[opt_key])
            if norm_opts is None:
                errors.append(StructuredInputError("SCHEMA", source_name, rec_label, opt_key, "list or A-D/1-4 dict", opt_note or "Invalid options structure.", False, "Provide options as a list or an {A,B,C,D} object."))
                continue
            conf = "MEDIUM" if opt_key in medium_opt_aliases else "HIGH"
            act = "exact" if (opt_key == "options" and opt_note is None) else "normalized"
            _rec_map(opt_key, "options", item[opt_key], "list[str]", conf, act)
            if opt_note:
                warnings.append(f"{rec_label}: {opt_note}.")
        else:
            errors.append(StructuredInputError("SCHEMA", source_name, rec_label, "options", "list[str]", "Missing 'options' field.", False, "Provide 'options' (list or A-D object)."))
            continue

        topic_key = next((k for k in topic_aliases if k in item and item[k]), None)
        topic_val = str(item[topic_key]).strip() if topic_key else None
        if topic_key:
            _rec_map(topic_key, "topic", item[topic_key], "str", "HIGH", "exact" if topic_key == "topic" else "normalized")

        for k in item:
            if k not in known_all and k not in medium_text_aliases and k not in medium_opt_aliases:
                unknown_fields.add(k)

        q_obj: dict[str, Any] = {
            "id": qid,
            "text": item[text_key].strip(),
            "keywords": kw_list,
            "options": norm_opts,
        }
        if topic_val:
            q_obj["topic"] = topic_val
        for extra_k in ("setter", "correct_answer", "answer"):
            if extra_k in item:
                q_obj[extra_k] = item[extra_k]
        normalized.append(q_obj)

    if errors:
        status = "Invalid"
    elif ambiguous:
        status = "Needs confirmation"
    elif warnings or any(m.action != "exact" for m in mappings):
        status = "Ready with warnings" if warnings else "Ready"
    else:
        status = "Ready"

    return SchemaAdaptationResult(
        category="questions",
        status=status,
        original_records=raw_data,
        normalized_data=normalized if not errors and not ambiguous else None,
        record_count=len(normalized),
        mappings=mappings,
        unknown_fields=sorted(unknown_fields),
        errors=errors,
        warnings=warnings,
        ambiguous_suggestions=ambiguous,
    )


def adapt_centers_data(
    raw_data: Any,
    source_name: str = "centers.json",
    known_question_ids: set[Any] | None = None,
) -> SchemaAdaptationResult:
    """Normalize dict or list-of-objects centre assignments into canonical {center_id: [qids]}."""
    mappings: list[FieldMapping] = []
    warnings: list[str] = []
    errors: list[StructuredInputError] = []
    normalized: dict[str, list[Any]] = {}

    if isinstance(raw_data, dict) and ("centers" in raw_data or "centres" in raw_data):
        wrap_key = "centers" if "centers" in raw_data else "centres"
        mappings.append(FieldMapping(wrap_key, "<root>", "list", "dict|list", "HIGH", "normalized"))
        raw_data = raw_data[wrap_key]

    if isinstance(raw_data, dict):
        if not raw_data:
            errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "non-empty mapping", "Centres mapping is empty.", False, "Provide at least one centre entry."))
        else:
            mappings.append(FieldMapping("<keys>", "center_id", "str", "str", "HIGH", "exact"))
            mappings.append(FieldMapping("<values>", "question_ids", "list", "list[int]", "HIGH", "exact"))
            for cid, qids in raw_data.items():
                if not isinstance(cid, str) or not cid.strip():
                    errors.append(StructuredInputError("SCHEMA", source_name, repr(cid), "center_id", "non-empty string", "Invalid centre ID.", False, "Use non-empty string centre IDs."))
                    continue
                if not isinstance(qids, list):
                    errors.append(StructuredInputError("SCHEMA", source_name, cid, "question_ids", "list", "Centre must map to a list of question IDs.", False, "Provide a list of question IDs."))
                    continue
                coerced = []
                for q in qids:
                    cq = _coerce_question_id(q)
                    if cq is None:
                        errors.append(StructuredInputError("SCHEMA", source_name, cid, "question_ids", "int|str", f"Invalid question ID {q!r}.", False, "Use valid question IDs."))
                    else:
                        coerced.append(cq)
                normalized[cid.strip()] = coerced

    elif isinstance(raw_data, list):
        if not raw_data:
            errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "non-empty list", "Centres list is empty.", False, "Provide at least one centre object."))
        cid_aliases = ("center_id", "centre_id", "centreId", "centerId")
        qid_aliases = ("question_ids", "assigned_question_ids", "questions", "assigned_questions")
        seen_maps: set[tuple[str, str]] = set()
        for idx, item in enumerate(raw_data):
            ctx = f"index {idx}"
            if not isinstance(item, dict):
                errors.append(StructuredInputError("SCHEMA", source_name, ctx, "*", "object", "Centre entry must be a JSON object.", False, "Provide {center_id, question_ids}."))
                continue
            ck = next((k for k in cid_aliases if k in item), None)
            qk = next((k for k in qid_aliases if k in item), None)
            if not ck or not qk:
                errors.append(StructuredInputError("SCHEMA", source_name, ctx, "center_id/question_ids", "center_id & question_ids", "Missing centre ID or question list.", False, "Include center_id (or centre_id) and question_ids."))
                continue
            cid_val = str(item[ck]).strip()
            if not cid_val:
                errors.append(StructuredInputError("SCHEMA", source_name, ctx, ck, "non-empty string", "Centre ID cannot be empty.", False, "Provide a valid centre ID."))
                continue
            if cid_val in normalized:
                errors.append(StructuredInputError("SEMANTIC", source_name, ctx, ck, "unique center_id", f"Duplicate centre ID {cid_val!r}.", False, "Merge or deduplicate centre records."))
                continue
            if (ck, "center_id") not in seen_maps:
                seen_maps.add((ck, "center_id"))
                mappings.append(FieldMapping(ck, "center_id", type(item[ck]).__name__, "str", "HIGH", "exact" if ck == "center_id" else "normalized"))
            if (qk, "question_ids") not in seen_maps:
                seen_maps.add((qk, "question_ids"))
                mappings.append(FieldMapping(qk, "question_ids", type(item[qk]).__name__, "list", "HIGH", "exact" if qk == "question_ids" else "normalized"))

            raw_qids = item[qk]
            if isinstance(raw_qids, str):
                raw_qids = [p.strip() for p in re.split(r"[,|;]", raw_qids) if p.strip()]
                warnings.append(f"{ctx}: split delimited question_ids string into list.")
            if not isinstance(raw_qids, list):
                errors.append(StructuredInputError("SCHEMA", source_name, ctx, qk, "list", "Assigned questions must be a list.", False, "Provide a list of question IDs."))
                continue
            coerced = []
            for q in raw_qids:
                cq = _coerce_question_id(q)
                if cq is not None:
                    coerced.append(cq)
            normalized[cid_val] = coerced
    else:
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "dict or list", f"Unsupported centres type {type(raw_data).__name__}.", False, "Upload a {center_id: [qids]} object or list of centre objects."))

    if not errors and known_question_ids is not None:
        missing_qids = sorted({q for qids in normalized.values() for q in qids if q not in known_question_ids}, key=str)
        if missing_qids:
            warnings.append(f"{len(missing_qids)} referenced question ID(s) not found in loaded Questions Data (e.g. {missing_qids[:5]}).")

    status = "Invalid" if errors else ("Ready with warnings" if warnings else "Ready")
    return SchemaAdaptationResult(
        category="centers",
        status=status,
        original_records=raw_data,
        normalized_data=normalized if not errors else None,
        record_count=len(normalized),
        mappings=mappings,
        errors=errors,
        warnings=warnings,
    )


def adapt_paper_integration_data(raw_data: Any, source_name: str = "papers.json") -> SchemaAdaptationResult:
    """Adapt supported paper integration aliases, Set A/B variants, and timestamps cleanly."""
    mappings: list[FieldMapping] = []
    warnings: list[str] = []
    errors: list[StructuredInputError] = []

    if not isinstance(raw_data, dict):
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "object", "Paper integration data must be a JSON object.", False, "Provide {papers, assignments, activations}."))
        return SchemaAdaptationResult("paper_integration", "Invalid", raw_data, None, 0, errors=errors)

    for req_key in ("papers", "assignments", "activations"):
        if not isinstance(raw_data.get(req_key), list):
            errors.append(StructuredInputError("SCHEMA", source_name, "<root>", req_key, "list", f"Missing or invalid '{req_key}' list.", False, f"Provide a '{req_key}' array."))
    if errors:
        return SchemaAdaptationResult("paper_integration", "Invalid", raw_data, None, 0, errors=errors)

    norm_bundle = {
        "schema_version": str(raw_data.get("schema_version", "1.0")),
        "synthetic_test_data": bool(raw_data.get("synthetic_test_data", False)),
        "papers": [],
        "assignments": [],
        "activations": [],
    }
    seen_maps: set[tuple[str, str]] = set()

    def _pick(obj: dict, canonical: str, aliases: tuple[str, ...]) -> Any:
        for k in (canonical,) + aliases:
            if k in obj and obj[k] is not None:
                if k != canonical and (k, canonical) not in seen_maps:
                    seen_maps.add((k, canonical))
                    mappings.append(FieldMapping(k, canonical, type(obj[k]).__name__, "str|list|dict", "HIGH", "normalized"))
                return obj[k]
        return None

    for idx, p in enumerate(raw_data["papers"]):
        if not isinstance(p, dict):
            errors.append(StructuredInputError("SCHEMA", source_name, f"papers[{idx}]", "*", "object", "Paper entry must be an object.", False, "Provide a paper object."))
            continue
        np = dict(p)
        for canon, aliases in [
            ("exam_id", ("examId",)),
            ("exam_session_id", ("session_id", "sessionId")),
            ("paper_id", ("paperId",)),
            ("paper_version", ("version", "paperVersion")),
            ("set_type", ("set", "paper_set")),
            ("question_ids", ("questions", "questionIds")),
        ]:
            val = _pick(p, canon, aliases)
            if val is not None:
                np[canon] = val

        if "set_type" in np:
            st_norm, changed = _normalize_set_type(np["set_type"])
            if st_norm:
                if changed:
                    warnings.append(f"papers[{idx}]: normalized set_type {np['set_type']!r} -> {st_norm!r}.")
                np["set_type"] = st_norm

        if "question_ids" in np and isinstance(np["question_ids"], list):
            np["question_ids"] = [_coerce_question_id(q) for q in np["question_ids"]]
            if "question_count" not in np:
                np["question_count"] = len(np["question_ids"])
                warnings.append(f"papers[{idx}]: derived question_count={np['question_count']} from question_ids.")

        for ts_field in ("generated_at", "created_at"):
            if ts_field in np and np[ts_field]:
                ts_norm, ts_changed = _normalize_timestamp(np[ts_field])
                if ts_norm and ts_changed:
                    warnings.append(f"papers[{idx}]: normalized {ts_field} to ISO-8601.")
                    np[ts_field] = ts_norm
        norm_bundle["papers"].append(np)

    for idx, a in enumerate(raw_data["assignments"]):
        if not isinstance(a, dict):
            errors.append(StructuredInputError("SCHEMA", source_name, f"assignments[{idx}]", "*", "object", "Assignment entry must be an object.", False, "Provide an assignment object."))
            continue
        na = dict(a)
        for canon, aliases in [
            ("assignment_id", ("assignmentId",)),
            ("exam_id", ("examId",)),
            ("center_id", ("centre_id", "centreId", "centerId")),
            ("paper_id", ("paperId",)),
            ("paper_version", ("version", "paperVersion")),
            ("set_type", ("set", "paper_set")),
        ]:
            val = _pick(a, canon, aliases)
            if val is not None:
                na[canon] = val
        if "set_type" in na:
            st_norm, changed = _normalize_set_type(na["set_type"])
            if st_norm:
                na["set_type"] = st_norm
        for ts_field in ("assigned_at", "delivered_at", "received_at"):
            if ts_field in na and na[ts_field]:
                ts_norm, ts_changed = _normalize_timestamp(na[ts_field])
                if ts_norm and ts_changed:
                    na[ts_field] = ts_norm
        norm_bundle["assignments"].append(na)

    for idx, act in enumerate(raw_data["activations"]):
        if not isinstance(act, dict):
            errors.append(StructuredInputError("SCHEMA", source_name, f"activations[{idx}]", "*", "object", "Activation entry must be an object.", False, "Provide an activation object."))
            continue
        nact = dict(act)
        for canon, aliases in [
            ("activation_id", ("activationId",)),
            ("exam_id", ("examId",)),
            ("center_id", ("centre_id", "centreId", "centerId")),
            ("paper_id", ("paperId",)),
            ("paper_version", ("version", "paperVersion")),
            ("set_type", ("set", "paper_set")),
            ("exam_session_id", ("session_id", "sessionId")),
        ]:
            val = _pick(act, canon, aliases)
            if val is not None:
                nact[canon] = val
        if "set_type" in nact:
            st_norm, _ = _normalize_set_type(nact["set_type"])
            if st_norm:
                nact["set_type"] = st_norm
        if "activated_at" in nact and nact["activated_at"]:
            ts_norm, _ = _normalize_timestamp(nact["activated_at"])
            if ts_norm:
                nact["activated_at"] = ts_norm
        norm_bundle["activations"].append(nact)

    total = len(norm_bundle["papers"]) + len(norm_bundle["assignments"]) + len(norm_bundle["activations"])
    status = "Invalid" if errors else ("Ready with warnings" if warnings else "Ready")
    return SchemaAdaptationResult(
        category="paper_integration",
        status=status,
        original_records=raw_data,
        normalized_data=norm_bundle if not errors else None,
        record_count=total,
        mappings=mappings,
        errors=errors,
        warnings=warnings,
    )


def adapt_evidence_bundle(raw_data: Any, source_name: str = "evidence.json") -> SchemaAdaptationResult:
    """Adapt top-level evidence bundle aliases while preserving signed payloads untouched."""
    mappings: list[FieldMapping] = []
    warnings: list[str] = []
    errors: list[StructuredInputError] = []

    if not isinstance(raw_data, dict):
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", "<root>", "object", "Evidence bundle must be a JSON object.", False, "Provide an object with trusted_public_key, signed_assignments, watermark_registry, audit_events."))
        return SchemaAdaptationResult("evidence_bundle", "Invalid", raw_data, None, 0, errors=errors)

    pk_key = next((k for k in ("trusted_public_key", "public_key") if k in raw_data), None)
    sa_key = next((k for k in ("signed_assignments", "assignments") if k in raw_data), None)
    ae_key = next((k for k in ("audit_events", "signed_audit_events") if k in raw_data), None)
    wm_key = next((k for k in ("watermark_registry", "watermarks") if k in raw_data), None)

    if pk_key and pk_key != "trusted_public_key":
        mappings.append(FieldMapping(pk_key, "trusted_public_key", type(raw_data[pk_key]).__name__, "str|null", "HIGH", "normalized"))
    if sa_key and sa_key != "signed_assignments":
        mappings.append(FieldMapping(sa_key, "signed_assignments", type(raw_data[sa_key]).__name__, "list", "HIGH", "normalized"))
    if ae_key and ae_key != "audit_events":
        mappings.append(FieldMapping(ae_key, "audit_events", type(raw_data[ae_key]).__name__, "list", "HIGH", "normalized"))
    if wm_key and wm_key != "watermark_registry":
        mappings.append(FieldMapping(wm_key, "watermark_registry", type(raw_data[wm_key]).__name__, "list|dict", "HIGH", "normalized"))

    pk_val = raw_data.get(pk_key) if pk_key else None
    sa_val = raw_data.get(sa_key) if sa_key else []
    ae_val = raw_data.get(ae_key) if ae_key else []
    wm_val = raw_data.get(wm_key) if wm_key else None

    if pk_val is not None and not isinstance(pk_val, str):
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", pk_key or "trusted_public_key", "str|null", "Public key must be a string or null.", False, "Provide PEM, 32-byte base64, or hex public key."))
    if sa_val is not None and not isinstance(sa_val, list):
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", sa_key or "signed_assignments", "list", "Signed assignments must be a list.", False, "Provide a list of signed assignment records."))
    if ae_val is not None and not isinstance(ae_val, list):
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", ae_key or "audit_events", "list", "Audit events must be a list.", False, "Provide a list of audit event records."))
    if wm_val is not None and not isinstance(wm_val, (list, dict)):
        errors.append(StructuredInputError("SCHEMA", source_name, "<root>", wm_key or "watermark_registry", "list|dict", "Watermark registry must be a list or dict.", False, "Provide watermark entries as list or map."))

    if not pk_val and (sa_val or ae_val):
        warnings.append("No trusted_public_key supplied; signed assignments and audit events will remain UNVERIFIED / MISSING_KEY.")

    # Signed payloads and signatures are referenced verbatim without modifying keys or values
    normalized = {
        "trusted_public_key": pk_val,
        "signed_assignments": sa_val if sa_val is not None else [],
        "audit_events": ae_val if ae_val is not None else [],
        "watermark_registry": wm_val,
    }
    count = len(normalized["signed_assignments"]) + len(normalized["audit_events"]) + (len(wm_val) if isinstance(wm_val, (list, dict)) else 0)
    status = "Invalid" if errors else ("Ready with warnings" if warnings else "Ready")
    return SchemaAdaptationResult(
        category="evidence_bundle",
        status=status,
        original_records=raw_data,
        normalized_data=normalized if not errors else None,
        record_count=count,
        mappings=mappings,
        errors=errors,
        warnings=warnings,
    )
