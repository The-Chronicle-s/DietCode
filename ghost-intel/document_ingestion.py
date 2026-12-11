import base64
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import io
from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET
import zipfile
import zlib

from PIL import Image, ImageOps, UnidentifiedImageError

from universal_input import MAX_UPLOAD_BYTES, check_zip_safety, inspect_uploaded_file

try:
    import pypdf

    PYPDF_AVAILABLE = True
except ImportError:
    PYPDF_AVAILABLE = False

try:
    import fitz  # PyMuPDF

    PYMUPDF_AVAILABLE = True
except ImportError:
    PYMUPDF_AVAILABLE = False

try:
    import docx as python_docx

    PYTHON_DOCX_AVAILABLE = True
except ImportError:
    PYTHON_DOCX_AVAILABLE = False

try:
    import pytesseract

    PYTESSERACT_AVAILABLE = True
except ImportError:
    PYTESSERACT_AVAILABLE = False


SUPPORTED_EXTENSIONS = {".pdf", ".docx", ".png", ".jpg", ".jpeg", ".txt"}
MIN_PAGE_TEXT_CHARS = 20
MAX_DOCUMENT_BYTES = MAX_UPLOAD_BYTES


def check_ocr_availability() -> dict:
    """Check whether Tesseract binary and pytesseract Python binding are available."""
    tesseract_path = shutil.which("tesseract")
    if not tesseract_path:
        for candidate in (
            r"C:\Program Files\Tesseract-OCR\tesseract.exe",
            r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        ):
            if Path(candidate).exists():
                tesseract_path = candidate
                break

    available = bool(tesseract_path and PYTESSERACT_AVAILABLE)
    if available:
        message = f"OCR available (Tesseract at {tesseract_path})."
    else:
        missing = []
        if not tesseract_path:
            missing.append("Tesseract OCR binary (tesseract.exe)")
        if not PYTESSERACT_AVAILABLE:
            missing.append("pytesseract Python package")
        message = (
            "OCR is unavailable: missing "
            + " and ".join(missing)
            + ". Install Tesseract OCR and `pip install pytesseract` "
            "(plus `pymupdf` or `pdf2image` + Poppler for scanned PDF pages)."
        )

    return {
        "available": available,
        "tesseract_path": tesseract_path,
        "pytesseract_installed": PYTESSERACT_AVAILABLE,
        "message": message,
    }


def compute_sha256(file_bytes: bytes) -> str:
    """Compute SHA-256 integrity fingerprint of the original uploaded file bytes."""
    return hashlib.sha256(file_bytes).hexdigest()


@dataclass
class ExtractedDocument:
    """Structured result of forensic document ingestion and text extraction."""

    filename: str
    file_type: str
    file_size_bytes: int
    sha256: str
    extracted_at: str
    extraction_method: str
    status: str
    page_count: int | None = None
    ocr_used: bool = False
    ocr_available: bool = False
    extracted_text: str = ""
    segments: list[dict] = field(default_factory=list)
    warnings: list[dict | str] = field(default_factory=list)
    error: str | None = None


def _decode_pdf_literal(raw_bytes: bytes) -> str:
    """Decode a PDF literal string inside (...) handling basic escapes."""
    out = bytearray()
    i = 0
    n = len(raw_bytes)
    while i < n:
        b = raw_bytes[i]
        if b == ord("\\") and i + 1 < n:
            nxt = raw_bytes[i + 1]
            if nxt in (ord("n"), ord("r"), ord("t"), ord("b"), ord("f")):
                mapping = {
                    ord("n"): ord("\n"),
                    ord("r"): ord("\r"),
                    ord("t"): ord("\t"),
                    ord("b"): ord("\b"),
                    ord("f"): ord("\f"),
                }
                out.append(mapping[nxt])
                i += 2
                continue
            elif nxt in (ord("\\"), ord("("), ord(")")):
                out.append(nxt)
                i += 2
                continue
            elif ord("0") <= nxt <= ord("7"):
                oct_digits = raw_bytes[i + 1 : i + 4]
                match = re.match(rb"[0-7]{1,3}", oct_digits)
                if match:
                    out.append(int(match.group(0), 8) & 0xFF)
                    i += 1 + len(match.group(0))
                    continue
        out.append(b)
        i += 1
    return out.decode("latin-1", errors="replace")


def _extract_text_from_pdf_stream(stream_bytes: bytes) -> str:
    """Extract text operators (Tj, TJ, ') from a decompressed PDF content stream."""
    texts: list[str] = []
    # Find BT ... ET text blocks
    for block in re.findall(rb"BT\b(.*?)\bET", stream_bytes, flags=re.DOTALL):
        # Match literal strings (...) followed by Tj/' or arrays [...] followed by TJ
        tokens = re.findall(
            rb"(\((?:\\.|[^\\()])*\))\s*(?:Tj|')|\[(.*?)\]\s*TJ",
            block,
            flags=re.DOTALL,
        )
        for lit, arr in tokens:
            if lit:
                texts.append(_decode_pdf_literal(lit[1:-1]))
            elif arr:
                parts = re.findall(rb"\((?:\\.|[^\\()])*\)", arr, flags=re.DOTALL)
                if parts:
                    texts.append("".join(_decode_pdf_literal(p[1:-1]) for p in parts))
    return "\n".join(t.strip() for t in texts if t.strip())


def _decode_pdf_stream(body: bytes, raw_stream: bytes) -> bytes | None:
    """Decode PDF stream filters (ASCII85Decode, FlateDecode) in order."""
    data = raw_stream
    # Check filter order in header
    filters = re.findall(rb"/(ASCII85Decode|FlateDecode)", body)
    if not filters:
        return data
    for flt in filters:
        if flt == b"ASCII85Decode":
            try:
                # Strip optional whitespace; handle both ~> terminated and unterminated
                cleaned = data.strip()
                if not cleaned.endswith(b"~>"):
                    cleaned = cleaned + b"~>"
                data = base64.a85decode(cleaned, adobe=True)
            except Exception:
                return None
        elif flt == b"FlateDecode":
            try:
                data = zlib.decompress(data.strip())
            except zlib.error:
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    return None
    return data


def _extract_pdf_pure_python(file_bytes: bytes) -> tuple[list[dict], list[int]]:
    """Fallback pure-Python PDF parser for searchable PDFs (handles FlateDecode streams)."""
    if not file_bytes.startswith(b"%PDF-"):
        raise ValueError("File does not have a valid %PDF- header.")

    # Parse indirect objects: `obj_num gen_num obj ... endobj`
    objects: dict[int, bytes] = {}
    for m in re.finditer(rb"(\d+)\s+\d+\s+obj\b(.*?)\bendobj", file_bytes, flags=re.DOTALL):
        objects[int(m.group(1))] = m.group(2)

    if not objects:
        raise ValueError("Corrupted or unreadable PDF: no PDF objects found.")

    # Locate Page objects (`/Type /Page` and not `/Pages`)
    page_objs: list[tuple[int, bytes]] = []
    for obj_id, body in objects.items():
        if re.search(rb"/Type\s*/Page\b(?!s)", body):
            page_objs.append((obj_id, body))

    # Fallback: if /Page objects aren't cleanly tagged, inspect all stream objects
    segments: list[dict] = []
    scanned_pages: list[int] = []

    if not page_objs:
        # Check if there are any compressed/uncompressed streams with text
        combined_texts = []
        for body in objects.values():
            sm = re.search(rb"stream\r?\n(.*?)endstream", body, flags=re.DOTALL)
            if not sm:
                continue
            raw_stream = sm.group(1)
            decoded = _decode_pdf_stream(body, raw_stream)
            if decoded is None:
                continue
            txt = _extract_text_from_pdf_stream(decoded)
            if txt:
                combined_texts.append(txt)
        if combined_texts:
            segments.append({"source_ref": "Page 1", "text": "\n".join(combined_texts), "method": "PDF text"})
        else:
            scanned_pages.append(1)
        return segments, scanned_pages

    for page_idx, (_, page_body) in enumerate(page_objs, start=1):
        content_ids = [
            int(cid)
            for cid in re.findall(rb"/Contents\s+(\d+)\s+\d+\s+R", page_body)
        ]
        if not content_ids:
            arr_match = re.search(rb"/Contents\s*\[(.*?)\]", page_body, flags=re.DOTALL)
            if arr_match:
                content_ids = [
                    int(cid)
                    for cid in re.findall(rb"(\d+)\s+\d+\s+R", arr_match.group(1))
                ]

        page_texts: list[str] = []
        for cid in content_ids:
            c_body = objects.get(cid, b"")
            sm = re.search(rb"stream\r?\n(.*?)endstream", c_body, flags=re.DOTALL)
            if not sm:
                continue
            raw_stream = sm.group(1)
            decoded = _decode_pdf_stream(c_body, raw_stream)
            if decoded is None:
                continue
            txt = _extract_text_from_pdf_stream(decoded)
            if txt:
                page_texts.append(txt)

        joined = "\n".join(page_texts).strip()
        if len(joined) < MIN_PAGE_TEXT_CHARS:
            scanned_pages.append(page_idx)
        if joined:
            segments.append({"source_ref": f"Page {page_idx}", "text": joined, "method": "PDF text"})

    return segments, scanned_pages


def _extract_pdf(file_bytes: bytes, ocr_info: dict) -> tuple[list[dict], int, str, list[str]]:
    """Extract text from searchable and mixed/scanned PDFs."""
    warnings: list[str] = []
    segments: list[dict] = []
    scanned_pages: list[int] = []
    page_count = 0
    ocr_used = False

    if PYMUPDF_AVAILABLE:
        doc = fitz.open(stream=file_bytes, filetype="pdf")
        page_count = len(doc)
        for page_idx, page in enumerate(doc, start=1):
            txt = page.get_text("text").strip()
            if len(txt) >= MIN_PAGE_TEXT_CHARS:
                segments.append({"source_ref": f"Page {page_idx}", "text": txt, "method": "PDF text"})
            else:
                scanned_pages.append(page_idx)
                if ocr_info["available"]:
                    pix = page.get_pixmap(dpi=200)
                    img = Image.open(io.BytesIO(pix.tobytes("png")))
                    ocr_txt = pytesseract.image_to_string(img).strip()
                    if ocr_txt:
                        ocr_used = True
                        segments.append({"source_ref": f"Page {page_idx} (OCR)", "text": ocr_txt, "method": "OCR"})
    elif PYPDF_AVAILABLE:
        reader = pypdf.PdfReader(io.BytesIO(file_bytes))
        page_count = len(reader.pages)
        for page_idx, page in enumerate(reader.pages, start=1):
            txt = (page.extract_text() or "").strip()
            if len(txt) >= MIN_PAGE_TEXT_CHARS:
                segments.append({"source_ref": f"Page {page_idx}", "text": txt, "method": "PDF text"})
            else:
                scanned_pages.append(page_idx)
    else:
        segments, scanned_pages = _extract_pdf_pure_python(file_bytes)
        page_count = max(
            [int(s["source_ref"].split()[1]) for s in segments if s["source_ref"].startswith("Page ")]
            + scanned_pages
            + [1]
        )

    if scanned_pages and not ocr_used:
        warnings.append(
            f"Page(s) {scanned_pages} contain missing or insufficient selectable text (likely scanned/image pages). "
            + ocr_info["message"]
        )

    if segments and ocr_used:
        method = "PDF text + OCR"
    elif ocr_used:
        method = "OCR"
    elif segments:
        method = "PDF text"
    else:
        method = "PDF text (none extracted)"

    return segments, page_count, method, warnings


def _extract_docx(file_bytes: bytes) -> tuple[list[dict], list[str]]:
    """Extract paragraphs and table contents from a DOCX file with source references."""
    warnings: list[str] = []
    segments: list[dict] = []

    _, zip_err = check_zip_safety(file_bytes)
    if zip_err:
        raise ValueError(zip_err)

    if PYTHON_DOCX_AVAILABLE:
        doc = python_docx.Document(io.BytesIO(file_bytes))
        for idx, para in enumerate(doc.paragraphs, start=1):
            txt = para.text.strip()
            if txt:
                segments.append({"source_ref": f"Paragraph {idx}", "text": txt, "method": "DOCX text"})
        for t_idx, table in enumerate(doc.tables, start=1):
            for r_idx, row in enumerate(table.rows, start=1):
                row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_text:
                    segments.append(
                        {"source_ref": f"Table {t_idx} Row {r_idx}", "text": row_text, "method": "DOCX text"}
                    )
        return segments, warnings

    # Built-in OOXML parser using zipfile + ElementTree
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            if "word/document.xml" not in zf.namelist():
                raise ValueError("Corrupted or invalid DOCX: missing 'word/document.xml'.")
            xml_bytes = zf.read("word/document.xml")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Corrupted DOCX file (invalid ZIP archive): {exc}") from exc

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ValueError(f"Corrupted DOCX XML content: {exc}") from exc

    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    body = root.find("w:body", ns)
    if body is None:
        return segments, ["DOCX document has no body element."]

    para_idx = 0
    table_idx = 0
    for child in body:
        tag = child.tag.split("}")[-1]
        if tag == "p":
            para_idx += 1
            txt = "".join(t.text or "" for t in child.findall(".//w:t", ns)).strip()
            if txt:
                segments.append({"source_ref": f"Paragraph {para_idx}", "text": txt, "method": "DOCX text"})
        elif tag == "tbl":
            table_idx += 1
            for r_idx, tr in enumerate(child.findall("w:tr", ns), start=1):
                cells = []
                for tc in tr.findall("w:tc", ns):
                    cell_txt = " ".join(
                        "".join(t.text or "" for t in p.findall(".//w:t", ns)).strip()
                        for p in tc.findall(".//w:p", ns)
                    ).strip()
                    if cell_txt:
                        cells.append(cell_txt)
                if cells:
                    segments.append(
                        {
                            "source_ref": f"Table {table_idx} Row {r_idx}",
                            "text": " | ".join(cells),
                            "method": "DOCX text",
                        }
                    )

    return segments, warnings


def _extract_image(file_bytes: bytes, ocr_info: dict) -> tuple[list[dict], bool, list[str]]:
    """Validate, preprocess (EXIF rotation + grayscale), and OCR an image if Tesseract is available."""
    warnings: list[str] = []
    try:
        img = Image.open(io.BytesIO(file_bytes))
        img.verify()
        img = Image.open(io.BytesIO(file_bytes))
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ValueError(f"Corrupted or unreadable image file: {exc}") from exc

    # Apply EXIF orientation normalization and convert to grayscale for cleaner OCR
    img = ImageOps.exif_transpose(img).convert("L")

    if not ocr_info["available"]:
        warnings.append(ocr_info["message"])
        return [], False, warnings

    text = pytesseract.image_to_string(img).strip()
    if not text:
        warnings.append("OCR completed on image, but no readable text was detected.")
        return [], True, warnings

    return [{"source_ref": "Image Page 1 (OCR)", "text": text, "method": "OCR"}], True, warnings


def ingest_document(filename: str, file_bytes: bytes) -> ExtractedDocument:
    """Ingest an uploaded leaked examination document and extract text with provenance."""
    safe_filename = Path(filename or "uploaded_document").name or "uploaded_document"
    ext = Path(safe_filename).suffix.lower()
    sha256_hash = compute_sha256(file_bytes)
    extracted_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ocr_info = check_ocr_availability()

    if len(file_bytes) > MAX_DOCUMENT_BYTES:
        return ExtractedDocument(
            filename=safe_filename,
            file_type=ext.lstrip(".").upper() or "UNKNOWN",
            file_size_bytes=len(file_bytes),
            sha256=sha256_hash,
            extracted_at=extracted_at,
            extraction_method="Rejected",
            status="FAILED",
            ocr_available=ocr_info["available"],
            error=f"File exceeds maximum allowed size ({MAX_DOCUMENT_BYTES // (1024 * 1024)} MB).",
        )

    if ext not in SUPPORTED_EXTENSIONS:
        return ExtractedDocument(
            filename=safe_filename,
            file_type=ext.lstrip(".").upper() or "UNKNOWN",
            file_size_bytes=len(file_bytes),
            sha256=sha256_hash,
            extracted_at=extracted_at,
            extraction_method="Unsupported",
            status="FAILED",
            ocr_available=ocr_info["available"],
            error=f"Unsupported file type '{ext}'. Supported types: {', '.join(sorted(SUPPORTED_EXTENSIONS))}.",
        )

    if not file_bytes:
        return ExtractedDocument(
            filename=safe_filename,
            file_type=ext.lstrip(".").upper(),
            file_size_bytes=0,
            sha256=sha256_hash,
            extracted_at=extracted_at,
            extraction_method=ext.lstrip(".").upper(),
            status="EMPTY",
            ocr_available=ocr_info["available"],
            warnings=["Uploaded file is empty (0 bytes)."],
        )

    inspection = inspect_uploaded_file(safe_filename, file_bytes)
    mismatch_warnings = list(inspection.warnings) if inspection.extension_mismatch else []

    try:
        if ext == ".txt":
            text = file_bytes.decode("utf-8-sig").strip()
            segments = [{"source_ref": "Text File", "text": text, "method": "TXT"}] if text else []
            status = "SUCCESS" if text else "EMPTY"
            warnings = [] if text else ["TXT file contains no readable text."]
            return ExtractedDocument(
                filename=safe_filename,
                file_type="TXT",
                file_size_bytes=len(file_bytes),
                sha256=sha256_hash,
                extracted_at=extracted_at,
                extraction_method="TXT",
                status=status,
                page_count=1,
                ocr_used=False,
                ocr_available=ocr_info["available"],
                extracted_text=text,
                segments=segments,
                warnings=warnings + mismatch_warnings,
            )

        if ext == ".pdf":
            segments, page_count, method, warnings = _extract_pdf(file_bytes, ocr_info)
            ocr_used = "OCR" in method
            combined = "\n".join(s["text"] for s in segments).strip()
            if combined and warnings:
                status = "PARTIAL"
            elif combined:
                status = "SUCCESS"
            elif not ocr_info["available"]:
                status = "OCR_UNAVAILABLE"
            else:
                status = "EMPTY"
                warnings.append("PDF contained no extractable text.")

            return ExtractedDocument(
                filename=safe_filename,
                file_type="PDF",
                file_size_bytes=len(file_bytes),
                sha256=sha256_hash,
                extracted_at=extracted_at,
                extraction_method=method,
                status=status,
                page_count=page_count,
                ocr_used=ocr_used,
                ocr_available=ocr_info["available"],
                extracted_text=combined,
                segments=segments,
                warnings=warnings + mismatch_warnings,
            )

        if ext == ".docx":
            segments, warnings = _extract_docx(file_bytes)
            combined = "\n".join(s["text"] for s in segments).strip()
            status = "SUCCESS" if combined else "EMPTY"
            if not combined:
                warnings.append("DOCX document contains no paragraphs or table text.")
            return ExtractedDocument(
                filename=safe_filename,
                file_type="DOCX",
                file_size_bytes=len(file_bytes),
                sha256=sha256_hash,
                extracted_at=extracted_at,
                extraction_method="DOCX text",
                status=status,
                page_count=None,
                ocr_used=False,
                ocr_available=ocr_info["available"],
                extracted_text=combined,
                segments=segments,
                warnings=warnings + mismatch_warnings,
            )

        # Image formats: .png, .jpg, .jpeg
        segments, ocr_used, warnings = _extract_image(file_bytes, ocr_info)
        combined = "\n".join(s["text"] for s in segments).strip()
        if combined:
            status = "SUCCESS"
        elif not ocr_info["available"]:
            status = "OCR_UNAVAILABLE"
        else:
            status = "EMPTY"
        return ExtractedDocument(
            filename=safe_filename,
            file_type=ext.lstrip(".").upper(),
            file_size_bytes=len(file_bytes),
            sha256=sha256_hash,
            extracted_at=extracted_at,
            extraction_method="OCR" if ocr_used else "OCR (unavailable)",
            status=status,
            page_count=1,
            ocr_used=ocr_used,
            ocr_available=ocr_info["available"],
            extracted_text=combined,
            segments=segments,
            warnings=warnings,
        )

    except (UnicodeDecodeError, ValueError) as exc:
        return ExtractedDocument(
            filename=safe_filename,
            file_type=ext.lstrip(".").upper(),
            file_size_bytes=len(file_bytes),
            sha256=sha256_hash,
            extracted_at=extracted_at,
            extraction_method=ext.lstrip(".").upper(),
            status="FAILED",
            ocr_available=ocr_info["available"],
            error=str(exc),
        )
    except Exception as exc:
        return ExtractedDocument(
            filename=safe_filename,
            file_type=ext.lstrip(".").upper() or "UNKNOWN",
            file_size_bytes=len(file_bytes),
            sha256=sha256_hash,
            extracted_at=extracted_at,
            extraction_method=ext.lstrip(".").upper() or "UNKNOWN",
            status="FAILED",
            ocr_available=ocr_info["available"],
            error=f"Document parsing failed: {type(exc).__name__}",
        )
