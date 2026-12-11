import base64
from dataclasses import dataclass, field
from datetime import datetime
import json
import re
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:  # pragma: no cover
    CRYPTOGRAPHY_AVAILABLE = False

VALID_AUDIT_EVENT_TYPES = {
    "PAPER_GENERATED",
    "PAPER_ASSIGNED",
    "PAPER_DELIVERED",
    "PAPER_ACCESSED",
    "RELEASE_AUTHORIZED",
    "PAPER_ACTIVATED",
    "BACKUP_ACTIVATED",
    "PAPER_RETRIEVED",
}

WATERMARK_PATTERN = re.compile(r"\bWM-[A-Z0-9]+(?:-[A-Z0-9]+)+\b")


def canonicalize_payload(payload: dict[str, Any]) -> bytes:
    """Serialize a payload deterministically for Ed25519 signature verification."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _load_ed25519_public_key(public_key_str: str | None):
    """Load an Ed25519 public key from PEM, base64, or hex."""
    if not CRYPTOGRAPHY_AVAILABLE or not public_key_str or not public_key_str.strip():
        return None
    raw = public_key_str.strip()
    if "BEGIN PUBLIC KEY" in raw:
        key = serialization.load_pem_public_key(raw.encode("utf-8"))
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise ValueError("Provided PEM key is not an Ed25519 public key.")
        return key
    try:
        key_bytes = base64.b64decode(raw, validate=True)
        if len(key_bytes) == 32:
            return ed25519.Ed25519PublicKey.from_public_bytes(key_bytes)
    except Exception:
        pass
    try:
        key_bytes = bytes.fromhex(raw)
        if len(key_bytes) == 32:
            return ed25519.Ed25519PublicKey.from_public_bytes(key_bytes)
    except Exception:
        pass
    raise ValueError("Unsupported public key format; expected PEM, 32-byte base64, or 32-byte hex.")


def _decode_signature(sig_str: str) -> bytes:
    """Decode a signature from base64 or hex."""
    raw = sig_str.strip()
    try:
        sig_bytes = base64.b64decode(raw, validate=True)
        if len(sig_bytes) == 64:
            return sig_bytes
    except Exception:
        pass
    try:
        sig_bytes = bytes.fromhex(raw)
        if len(sig_bytes) == 64:
            return sig_bytes
    except Exception:
        pass
    raise ValueError("Invalid Ed25519 signature encoding.")


def _verify_ed25519(payload: dict[str, Any], signature_str: str | None, public_key_str: str | None) -> str:
    """Return 'VERIFIED', 'INVALID_SIGNATURE', 'UNVERIFIED', 'MISSING_KEY', or 'UNAVAILABLE'."""
    if not CRYPTOGRAPHY_AVAILABLE:
        return "UNAVAILABLE"
    if not signature_str:
        return "UNVERIFIED"
    if not public_key_str:
        return "MISSING_KEY"
    try:
        pub_key = _load_ed25519_public_key(public_key_str)
        sig_bytes = _decode_signature(signature_str)
        pub_key.verify(sig_bytes, canonicalize_payload(payload))
        return "VERIFIED"
    except (InvalidSignature, ValueError):
        return "INVALID_SIGNATURE"


def verify_signed_assignment(
    signed_record: dict[str, Any],
    public_key_str: str | None,
    paper_bundle=None,
) -> dict[str, Any]:
    """Verify an Ed25519-signed centre assignment record against the trusted public key and bundle."""
    required_fields = [
        "assignment_id",
        "exam_id",
        "exam_session_id",
        "center_id",
        "paper_id",
        "paper_version",
        "set_type",
        "assigned_at",
    ]
    payload = signed_record.get("payload", signed_record)
    missing = [f for f in required_fields if f not in payload]
    if missing:
        return {
            "status": "INVALID_PAYLOAD",
            "center_id": payload.get("center_id"),
            "assignment_id": payload.get("assignment_id"),
            "paper_id": payload.get("paper_id"),
            "detail": f"Missing required signed assignment fields: {', '.join(missing)}.",
        }

    canonical_fields = {f: payload[f] for f in required_fields}
    sig_status = _verify_ed25519(
        canonical_fields,
        signed_record.get("signature"),
        public_key_str,
    )

    if sig_status != "VERIFIED":
        return {
            "status": sig_status,
            "center_id": payload["center_id"],
            "assignment_id": payload["assignment_id"],
            "paper_id": payload["paper_id"],
            "paper_version": payload["paper_version"],
            "set_type": payload["set_type"],
            "detail": f"Signed assignment verification status: {sig_status}.",
        }

    # Cross-check against uploaded paper integration records when available
    if paper_bundle is not None:
        matching_asn = next(
            (
                a
                for a in paper_bundle.assignments
                if a.assignment_id == payload["assignment_id"]
                and a.exam_id == payload["exam_id"]
                and a.center_id == payload["center_id"]
                and a.paper_id == payload["paper_id"]
                and a.paper_version == payload["paper_version"]
                and a.set_type == payload["set_type"]
            ),
            None,
        )
        if matching_asn is None:
            return {
                "status": "MISMATCHED_ASSIGNMENT",
                "center_id": payload["center_id"],
                "assignment_id": payload["assignment_id"],
                "paper_id": payload["paper_id"],
                "paper_version": payload["paper_version"],
                "set_type": payload["set_type"],
                "detail": (
                    f"Signature valid, but assignment {payload['assignment_id']} for centre "
                    f"{payload['center_id']} does not match uploaded paper integration records."
                ),
            }

    return {
        "status": "VERIFIED",
        "center_id": payload["center_id"],
        "assignment_id": payload["assignment_id"],
        "exam_id": payload["exam_id"],
        "exam_session_id": payload["exam_session_id"],
        "paper_id": payload["paper_id"],
        "paper_version": payload["paper_version"],
        "set_type": payload["set_type"],
        "assigned_at": payload["assigned_at"],
        "detail": (
            f"Ed25519 signature verified for assignment {payload['assignment_id']} "
            f"(Centre {payload['center_id']}, Paper {payload['paper_id']} / {payload['paper_version']})."
        ),
    }


def extract_watermark_markers(text: str) -> list[str]:
    """Extract visible centre watermark identifiers (e.g., WM-C003-2026) from document text."""
    if not text:
        return []
    seen: set[str] = set()
    markers: list[str] = []
    for m in WATERMARK_PATTERN.findall(text.upper()):
        if m not in seen:
            seen.add(m)
            markers.append(m)
    return markers


def verify_watermarks(
    extracted_text: str,
    watermark_registry: list[dict] | dict[str, dict] | None,
    paper_bundle=None,
    ingested_doc=None,
) -> dict[str, Any]:
    """Verify extracted watermark markers against the trusted watermark registry."""
    markers = extract_watermark_markers(extracted_text)

    if ingested_doc is not None and ingested_doc.status in ("OCR_UNAVAILABLE", "PARTIAL", "EMPTY", "FAILED"):
        quality_note = (
            f"Document extraction status is {ingested_doc.status}; scanning, cropping, or "
            "unavailable OCR may prevent watermark extraction."
        )
    else:
        quality_note = ""

    if not markers:
        return {
            "status": "NO_WATERMARK_DETECTED",
            "extracted_markers": [],
            "verified_matches": [],
            "unknown_markers": [],
            "invalid_markers": [],
            "quality_note": quality_note,
            "detail": "No extractable watermark identifier found in the document text.",
        }

    reg_map: dict[str, dict] = {}
    if isinstance(watermark_registry, dict):
        reg_map = {str(k).upper(): v for k, v in watermark_registry.items()}
    elif isinstance(watermark_registry, list):
        for entry in watermark_registry:
            if isinstance(entry, dict) and "watermark_id" in entry:
                reg_map[str(entry["watermark_id"]).upper()] = entry

    verified_matches: list[dict] = []
    unknown_markers: list[str] = []
    invalid_markers: list[dict] = []

    known_papers = {p.paper_id: p for p in paper_bundle.papers} if paper_bundle else {}

    for wm_id in markers:
        entry = reg_map.get(wm_id)
        if entry is None:
            unknown_markers.append(wm_id)
            continue

        if paper_bundle is not None:
            paper = known_papers.get(entry.get("paper_id"))
            if (
                paper is None
                or paper.exam_id != entry.get("exam_id")
                or paper.paper_version != entry.get("paper_version")
                or paper.set_type != entry.get("set_type")
            ):
                invalid_markers.append(
                    {
                        "watermark_id": wm_id,
                        "reason": "Registry entry does not match known exam/paper_version/set_type.",
                    }
                )
                continue

        verified_matches.append(
            {
                "watermark_id": wm_id,
                "exam_id": entry.get("exam_id"),
                "paper_id": entry.get("paper_id"),
                "paper_version": entry.get("paper_version"),
                "center_id": entry.get("center_id"),
                "set_type": entry.get("set_type"),
                "assignment_id": entry.get("assignment_id"),
            }
        )

    if verified_matches and not unknown_markers and not invalid_markers:
        status = "VERIFIED"
    elif verified_matches:
        status = "PARTIAL_OR_CONFLICTING"
    elif invalid_markers:
        status = "INVALID_WATERMARK"
    else:
        status = "UNKNOWN_WATERMARK"

    return {
        "status": status,
        "extracted_markers": markers,
        "verified_matches": verified_matches,
        "unknown_markers": unknown_markers,
        "invalid_markers": invalid_markers,
        "quality_note": quality_note,
        "detail": (
            f"Extracted {len(markers)} marker(s): {len(verified_matches)} registered, "
            f"{len(unknown_markers)} unknown, {len(invalid_markers)} invalid."
        ),
    }


def verify_audit_events(
    audit_events: list[dict] | None,
    public_key_str: str | None,
) -> list[dict]:
    """Verify cryptographic signatures on examination access and release audit records."""
    if not audit_events:
        return []

    results: list[dict] = []
    for item in audit_events:
        if not isinstance(item, dict):
            continue
        payload = item.get("payload", item)
        event_type = str(payload.get("event_type", "")).upper()
        if event_type not in VALID_AUDIT_EVENT_TYPES:
            results.append(
                {
                    "event_id": payload.get("event_id"),
                    "event_type": event_type,
                    "status": "INVALID_EVENT_TYPE",
                    "center_id": payload.get("center_id"),
                    "timestamp": payload.get("timestamp"),
                    "detail": f"Unsupported audit event_type {event_type!r}.",
                }
            )
            continue

        # Canonicalize all payload fields except 'signature'
        signable = {k: v for k, v in payload.items() if k != "signature"}
        sig_status = _verify_ed25519(signable, item.get("signature"), public_key_str)
        results.append(
            {
                "event_id": payload.get("event_id"),
                "event_type": event_type,
                "exam_id": payload.get("exam_id"),
                "center_id": payload.get("center_id"),
                "paper_id": payload.get("paper_id"),
                "paper_version": payload.get("paper_version"),
                "set_type": payload.get("set_type"),
                "actor_id": payload.get("actor_id") or payload.get("service_id"),
                "timestamp": payload.get("timestamp"),
                "assignment_id": payload.get("assignment_id"),
                "metadata": payload.get("metadata", {}),
                "status": sig_status,
                "detail": f"Audit event {payload.get('event_id')} ({event_type}): {sig_status}.",
            }
        )
    return results


def build_evidence_timeline(
    paper_bundle=None,
    signed_assignment_results: list[dict] | None = None,
    verified_audit_results: list[dict] | None = None,
    investigated_at: str | None = None,
) -> list[dict]:
    """Build a chronological timeline distinguishing verified, unverified, and missing timestamps."""
    events: list[dict] = []

    if paper_bundle is not None:
        for p in paper_bundle.papers:
            events.append(
                {
                    "timestamp": p.generated_at,
                    "event": f"Paper Generated ({p.paper_id}, Set {p.set_type})",
                    "center_id": "System",
                    "source": "paper_integration",
                    "verification_status": "UNVERIFIED" if p.generated_at else "MISSING_TIMESTAMP",
                }
            )
        for a in paper_bundle.assignments:
            events.append(
                {
                    "timestamp": a.assigned_at,
                    "event": f"Paper Assigned ({a.paper_id} -> {a.center_id})",
                    "center_id": a.center_id,
                    "source": "paper_integration",
                    "verification_status": "UNVERIFIED",
                }
            )
            if a.delivered_at:
                events.append(
                    {
                        "timestamp": a.delivered_at,
                        "event": f"Paper Delivery ({a.delivery_status}: {a.paper_id})",
                        "center_id": a.center_id,
                        "source": "paper_integration",
                        "verification_status": "UNVERIFIED",
                    }
                )
        for act in paper_bundle.activations:
            events.append(
                {
                    "timestamp": act.activated_at,
                    "event": f"Paper Activated ({act.paper_id}, {act.activation_reason})",
                    "center_id": act.center_id,
                    "source": "paper_integration",
                    "verification_status": "UNVERIFIED",
                }
            )

    for sa in signed_assignment_results or []:
        if sa.get("assigned_at"):
            events.append(
                {
                    "timestamp": sa["assigned_at"],
                    "event": f"Signed Assignment ({sa['assignment_id']} -> {sa['center_id']})",
                    "center_id": sa.get("center_id"),
                    "source": "signed_assignment",
                    "verification_status": sa["status"],
                }
            )

    for ev in verified_audit_results or []:
        ts = ev.get("timestamp")
        events.append(
            {
                "timestamp": ts,
                "event": f"Audit: {ev['event_type']} ({ev.get('paper_id')})",
                "center_id": ev.get("center_id") or "System",
                "source": "audit_log",
                "verification_status": ev["status"] if ts else "MISSING_TIMESTAMP",
            }
        )

    if investigated_at:
        events.append(
            {
                "timestamp": investigated_at,
                "event": "Uploaded Leaked Document Investigated (not inferred leak time)",
                "center_id": "Investigator",
                "source": "document_ingestion",
                "verification_status": "INVESTIGATION_TIME",
            }
        )

    def sort_key(item: dict):
        ts = item.get("timestamp")
        if not ts:
            return (1, "")
        try:
            dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            return (0, dt.isoformat())
        except ValueError:
            return (1, str(ts))

    events.sort(key=sort_key)
    return events


def correlate_evidence(
    center_assessment: dict,
    paper_bundle=None,
    extracted_text: str = "",
    ingested_doc=None,
    evidence_bundle: dict | None = None,
    investigated_at: str | None = None,
) -> dict:
    """Correlate question/paper matches with cryptographic assignments, watermarks, and audit logs."""
    eb = evidence_bundle or {}
    public_key = eb.get("trusted_public_key")
    signed_assignments = eb.get("signed_assignments", [])
    watermark_registry = eb.get("watermark_registry")
    audit_events = eb.get("audit_events", [])

    signed_results = [
        verify_signed_assignment(sa, public_key, paper_bundle=paper_bundle)
        for sa in signed_assignments
    ]
    watermark_result = verify_watermarks(
        extracted_text,
        watermark_registry,
        paper_bundle=paper_bundle,
        ingested_doc=ingested_doc,
    )
    audit_results = verify_audit_events(audit_events, public_key)

    supporting_evidence: list[str] = []
    conflicting_evidence: list[str] = []
    missing_evidence: list[str] = []
    verified_records_for_scorer: list[dict] = []

    verified_sa_centers: set[str] = set()
    for sr in signed_results:
        if sr["status"] == "VERIFIED":
            cid = sr["center_id"]
            verified_sa_centers.add(cid)
            supporting_evidence.append(sr["detail"])
            verified_records_for_scorer.append(
                {
                    "center_id": cid,
                    "evidence_type": "signed_assignment_id",
                    "verified": True,
                    "detail": sr["assignment_id"],
                }
            )
        else:
            conflicting_evidence.append(sr["detail"])

    verified_wm_centers: set[str] = set()
    for wm in watermark_result["verified_matches"]:
        cid = wm.get("center_id")
        if cid:
            verified_wm_centers.add(cid)
            supporting_evidence.append(
                f"Registered watermark {wm['watermark_id']} maps to Centre {cid} "
                f"(Paper {wm['paper_id']} / {wm['paper_version']})."
            )
            verified_records_for_scorer.append(
                {
                    "center_id": cid,
                    "evidence_type": "watermark",
                    "verified": True,
                    "detail": wm["watermark_id"],
                }
            )

    if watermark_result["unknown_markers"]:
        conflicting_evidence.append(
            f"Unknown watermark marker(s) not in trusted registry: {watermark_result['unknown_markers']}."
        )
    if watermark_result["invalid_markers"]:
        conflicting_evidence.append(
            f"Invalid watermark marker(s): {watermark_result['invalid_markers']}."
        )

    # Check conflict between verified watermark centre and verified signed assignment centre
    if verified_wm_centers and verified_sa_centers and not (verified_wm_centers & verified_sa_centers):
        conflicting_evidence.append(
            f"Contradiction: verified watermark points to {sorted(verified_wm_centers)} "
            f"while verified signed assignment points to {sorted(verified_sa_centers)}."
        )

    for ev in audit_results:
        if ev["status"] == "VERIFIED":
            cid = ev.get("center_id")
            supporting_evidence.append(ev["detail"])
            if cid:
                verified_records_for_scorer.append(
                    {
                        "center_id": cid,
                        "evidence_type": "audit_record",
                        "verified": True,
                        "detail": f"{ev['event_type']}:{ev['event_id']}",
                    }
                )
        elif ev["status"] in ("INVALID_SIGNATURE", "INVALID_EVENT_TYPE"):
            conflicting_evidence.append(ev["detail"])

    if not any(sr["status"] == "VERIFIED" for sr in signed_results):
        missing_evidence.append("Verified Ed25519-signed centre assignment record")
    if not watermark_result["verified_matches"]:
        missing_evidence.append("Verified centre-specific watermark from trusted registry")
    if not any(ev["status"] == "VERIFIED" for ev in audit_results):
        missing_evidence.append("Authenticated examination access/release audit record")

    timeline = build_evidence_timeline(
        paper_bundle=paper_bundle,
        signed_assignment_results=signed_results,
        verified_audit_results=audit_results,
        investigated_at=investigated_at,
    )

    return {
        "signed_assignment_results": signed_results,
        "watermark_result": watermark_result,
        "audit_results": audit_results,
        "supporting_evidence": supporting_evidence,
        "conflicting_evidence": conflicting_evidence,
        "missing_evidence": missing_evidence,
        "verified_records_for_scorer": verified_records_for_scorer,
        "has_conflicts": len(conflicting_evidence) > 0,
        "timeline": timeline,
    }
