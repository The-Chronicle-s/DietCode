"""Portal 3: Student CBT Terminal (One-Question-at-a-Time Streaming, Watermark & Wipe)."""

import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from security_monitoring import GhostCommandEngine, IncidentSeverity

from .centre_server import ExamCentreServerService
from .dispatch import DispatchError
from .persistence import WorkflowDatabase


@dataclass
class StudentExamSession:
    """Active student CBT session streaming 1 question at a time."""

    exam_session_id: str
    centre_id: str
    seat_id: str
    paper_id: str
    total_questions: int
    student_id: str = ""
    variant: str = "A"
    started_at: str = ""
    expires_at_epoch: int = 0
    active: bool = True
    answers: Dict[int, str] = field(default_factory=dict)
    delivered_indices: Set[int] = field(default_factory=set)
    violations: List[Dict[str, str]] = field(default_factory=list)


class StudentCBTSessionService:
    """Streams single questions from an unlocked CentreRAMSession without exposing the full paper."""

    def __init__(
        self,
        centre_server: ExamCentreServerService,
        command: GhostCommandEngine,
        db: Optional[WorkflowDatabase] = None,
    ) -> None:
        self._centre = centre_server
        self._command = command
        self._db = db
        self._lock = threading.Lock()
        self._sessions: Dict[str, StudentExamSession] = {}
        if self._db is not None:
            self._load_from_db()

    def _load_from_db(self) -> None:
        if self._db is None:
            return
        for row in self._db.load_student_sessions():
            self._sessions[row["exam_session_id"]] = StudentExamSession(
                exam_session_id=row["exam_session_id"],
                centre_id=row["centre_id"],
                seat_id=row["seat_id"],
                paper_id=row["paper_id"],
                total_questions=int(row["total_questions"]),
                student_id=row["student_id"],
                variant=row["variant"],
                started_at=row["started_at"],
                expires_at_epoch=int(row["expires_at_epoch"]),
                active=not bool(row["terminated"]),
                answers=dict(row["answers"]),
                delivered_indices=set(row["delivered_indices"]),
                violations=list(row["violations"]),
            )

    def _persist_session(self, sess: StudentExamSession) -> None:
        if self._db is None:
            return
        self._db.save_student_session(
            {
                "exam_session_id": sess.exam_session_id,
                "centre_id": sess.centre_id,
                "seat_id": sess.seat_id,
                "student_id": sess.student_id or sess.seat_id,
                "variant": sess.variant,
                "paper_id": sess.paper_id,
                "total_questions": sess.total_questions,
                "started_at": sess.started_at,
                "expires_at_epoch": sess.expires_at_epoch,
                "terminated": not sess.active,
                "answers": {str(k): v for k, v in sess.answers.items()},
                "delivered_indices": sorted(list(sess.delivered_indices)),
                "violations": sess.violations,
            }
        )

    def start_session(
        self,
        centre_id: str,
        seat_id: str,
        student_id: str = "",
        variant: str = "A",
        duration_seconds: int = 10800,
        release_time_utc: Optional[datetime] = None,
    ) -> StudentExamSession:
        if not seat_id or not seat_id.strip():
            raise DispatchError("Seat ID is required")
        if variant not in ("A", "B"):
            raise DispatchError("Paper variant must be A or B")
        if release_time_utc is not None and datetime.now(timezone.utc) < release_time_utc:
            raise DispatchError("Early release blocked: scheduled release time T has not arrived")
        ram = self._centre.get_active_ram_session(centre_id)
        if ram is None or not ram.student_dispatch_enabled:
            raise DispatchError(f"Centre {centre_id} has no active unlocked exam session for student dispatch")

        clean_seat = seat_id.strip()
        clean_student = (student_id or clean_seat).strip()

        # Idempotent reconnect: if an active session already exists for (centre_id, clean_seat, clean_student), resume it
        with self._lock:
            for existing in self._sessions.values():
                if (
                    existing.active
                    and existing.centre_id == centre_id
                    and existing.seat_id == clean_seat
                    and (existing.student_id == clean_student or not student_id)
                ):
                    return existing

        now = datetime.now(timezone.utc)
        sid = f"CBT-{centre_id}-{clean_seat}-{secrets.token_hex(4)}"
        sess = StudentExamSession(
            exam_session_id=sid,
            centre_id=centre_id,
            seat_id=clean_seat,
            student_id=clean_student,
            variant=variant,
            paper_id=ram.paper_id,
            total_questions=len(ram.decrypted_paper.get("questions", [])),
            started_at=now.isoformat(),
            expires_at_epoch=int(now.timestamp()) + duration_seconds,
        )
        with self._lock:
            self._sessions[sid] = sess
        self._persist_session(sess)

        self._command.ingest_event(
            event_id=f"cbt-start-{sid}",
            source_module="M5_HARDWARE",
            category="STUDENT_CBT",
            severity=IncidentSeverity.LOW,
            action="student_cbt_started",
            result="ALLOW",
            correlation_id=sid,
            actor_id=seat_id.strip(),
            centre_id=centre_id,
            paper_id=ram.paper_id,
        )
        return sess

    def get_single_question(self, exam_session_id: str, index: int) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(exam_session_id)
            if sess is None or not sess.active:
                raise DispatchError("Student exam session is invalid or terminated")
            if sess.expires_at_epoch and int(datetime.now(timezone.utc).timestamp()) >= sess.expires_at_epoch:
                sess.active = False
                self._persist_session(sess)
                raise DispatchError("Student exam time expired")
            if index < 0 or index >= sess.total_questions:
                raise DispatchError(f"Question index out of range: {index}")
            sess.delivered_indices.add(index)
            selected_ans = sess.answers.get(index, "")
            self._persist_session(sess)

        ram = self._centre.get_active_ram_session(sess.centre_id)
        if ram is None:
            raise DispatchError("Centre RAM session expired")

        q = ram.decrypted_paper["questions"][index]
        now_iso = datetime.now(timezone.utc).isoformat()
        # Stream ONLY the single question & options (never full paper, never correct_option/explanation)
        return {
            "exam_session_id": exam_session_id,
            "index": index,
            "total_questions": sess.total_questions,
            "question_id": q["question_id"],
            "question_text": q["question_text"],
            "option_A": q["option_A"],
            "option_B": q["option_B"],
            "option_C": q["option_C"],
            "option_D": q["option_D"],
            "selected_option": selected_ans,
            "watermark": f"{sess.centre_id} | {sess.seat_id} | {now_iso}",
        }

    def submit_answer(self, exam_session_id: str, index: int, option: str) -> None:
        if option not in ("A", "B", "C", "D"):
            raise DispatchError("Option must be A, B, C, or D")
        with self._lock:
            sess = self._sessions.get(exam_session_id)
            if sess is None or not sess.active:
                raise DispatchError("Student exam session is invalid or terminated")
            sess.answers[index] = option
            self._persist_session(sess)

    def log_violation(self, exam_session_id: str, violation_type: str) -> Dict[str, str]:
        with self._lock:
            sess = self._sessions.get(exam_session_id)
            if sess is None or not sess.active:
                raise DispatchError("Student exam session is invalid or terminated")
            ts_iso = datetime.now(timezone.utc).isoformat()
            entry = {"type": violation_type, "timestamp": ts_iso}
            sess.violations.append(entry)
            self._persist_session(sess)

        self._command.ingest_event(
            event_id=f"cbt-viol-{exam_session_id}-{secrets.token_hex(4)}",
            source_module="M6_INSIDER",
            category="CBT_VIOLATION",
            severity=IncidentSeverity.MEDIUM,
            action=f"cbt_{violation_type}",
            result="MONITOR",
            correlation_id=exam_session_id,
            actor_id=sess.seat_id,
            centre_id=sess.centre_id,
            paper_id=sess.paper_id,
            metadata={"violation_type": violation_type},
        )
        return entry

    def end_exam_and_wipe(self, exam_session_id: str) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(exam_session_id)
            if sess is None:
                raise DispatchError("Student exam session not found")
            answered = len(sess.answers)
            sess.active = False
            self._persist_session(sess)
            sess.answers.clear()
            sess.violations.clear()

        self._command.ingest_event(
            event_id=f"cbt-end-{exam_session_id}",
            source_module="M5_HARDWARE",
            category="STUDENT_CBT",
            severity=IncidentSeverity.LOW,
            action="student_cbt_ended_wiped",
            result="ALLOW",
            correlation_id=exam_session_id,
            actor_id=sess.seat_id,
            centre_id=sess.centre_id,
            paper_id=sess.paper_id,
            metadata={"answered_count": answered},
        )
        return {
            "terminated": True,
            "exam_session_id": exam_session_id,
            "answered_count": answered,
            "memory_note": "Session invalidated and answer buffers cleared best-effort; physical RAM zeroisation cannot be guaranteed in Python/browsers.",
        }
