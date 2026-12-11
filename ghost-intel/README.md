# GHOST INTEL — Examination Leak Investigation Module

**What it does:** Leak investigation module that ingests suspicious examination documents (PDF, DOCX, PNG, JPG, TXT), matches leaked exam text back to the reference question bank and Set A / Set B paper versions, evaluates examination-centre overlap, verifies Ed25519 signatures and watermarks, and produces a confidence-calibrated verdict and concise forensic PDF report.

## How to Run

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Module Overview

- `app.py` — Streamlit investigator interface, 5-step investigation workflow, and PDF/TXT/JSON report exports.
- `matcher.py` — Full-text-first and chunked question matching engine (exact, fuzzy, modified, and semantic similarity).
- `scorer.py` — Examination-centre overlap scoring, unique vs. shared question analysis, and independent evidence aggregation.
- `verdict.py` — Responsible investigation verdict engine distinguishing insufficient, content-associated, possible, and corroborated centre associations.
- `document_ingestion.py` — Multi-format document extraction (PDF, DOCX, TXT, PNG/JPG) with SHA-256 integrity hashing and OCR detection.
- `paper_integration.py` — Set A / Set B paper, centre assignment, and activation lifecycle validation and analysis.
- `evidence_verification.py` — Ed25519 cryptographic signature verification, watermark registry matching, and chronological timeline builder.
- `universal_input.py` — Magic-byte file inspection, ZIP-bomb protection, CSV/XLSX tabular parsing, and controlled schema normalization.
- `dataset_state.py` — Authoritative dataset state management preventing silent demo leakage or stale session contamination.
- `pdf_report.py` — Compact, fail-safe ReportLab forensic PDF report generator.
