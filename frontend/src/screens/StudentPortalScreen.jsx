import React, { useEffect, useState } from "react";
import { ErrorBanner, StatCard, StatusBadge } from "../components/UI";

export function StudentPortalScreen({ client, initialCentreId = "CTR-001", initialVariant = "A" }) {
  const [centreId, setCentreId] = useState(initialCentreId);
  const [seatId, setSeatId] = useState("SEAT-01");
  const [studentId, setStudentId] = useState("STU-001");
  const [variant, setVariant] = useState(initialVariant);

  useEffect(() => {
    setCentreId(initialCentreId);
  }, [initialCentreId]);

  useEffect(() => {
    setVariant(initialVariant);
  }, [initialVariant]);
  const [session, setSession] = useState(null);
  const [question, setQuestion] = useState(null);
  const [index, setIndex] = useState(0);
  const [violations, setViolations] = useState([]);
  const [terminatedMsg, setTerminatedMsg] = useState("");
  const [error, setError] = useState("");
  const [remainingSec, setRemainingSec] = useState(null);
  const [lockdown, setLockdown] = useState(false);
  const [destroyedKeys, setDestroyedKeys] = useState(0);
  const [lastReceipt, setLastReceipt] = useState("");

  useEffect(() => {
    if (typeof client.subscribeSecurityEvents !== "function") return undefined;
    const unsub = client.subscribeSecurityEvents((evName, data) => {
      if (evName === "kill_switch" || (evName === "connected" && data?.lockdownActive)) {
        setSession(null);
        setQuestion(null);
        setViolations([]);
        setLockdown(true);
      } else if (evName === "lockdown_cleared") {
        setLockdown(false);
      }
    });
    return () => unsub();
  }, [client]);

  useEffect(() => {
    if (!session?.expires_at_epoch) return undefined;
    const tick = () => {
      const rem = Math.max(0, Math.floor(session.expires_at_epoch - Date.now() / 1000));
      setRemainingSec(rem);
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [session]);

  async function loadQuestion(esid, idx, destroyPrev = false) {
    setError("");
    try {
      if (destroyPrev && typeof client.securitySuiteDestroyQuestionKey === "function") {
        const res = await client.securitySuiteDestroyQuestionKey();
        if (typeof res?.destroyedCount === "number") setDestroyedKeys(res.destroyedCount);
      }
      const q = await client.studentQuestion(esid, idx);
      setQuestion(q);
      setIndex(idx);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleStart(e) {
    e.preventDefault();
    setError("");
    setTerminatedMsg("");
    try {
      const res = await client.studentStart(centreId, seatId, studentId, variant);
      setSession(res);
      await loadQuestion(res.exam_session_id, 0);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleSelectOption(opt) {
    if (!session) return;
    try {
      await client.studentAnswer(session.exam_session_id, index, opt);
      if (typeof client.securitySuiteBlindSubmit === "function") {
        client
          .securitySuiteBlindSubmit(session.student_id, question?.question_id || `Q-${index + 1}`, opt, "A")
          .then((sub) => {
            if (sub?.receiptHmac) setLastReceipt(sub.receiptHmac);
          })
          .catch(() => {});
      }
      setQuestion((prev) => (prev ? { ...prev, selected_option: opt } : prev));
    } catch (err) {
      setError(err.message);
    }
  }

  async function recordViolation(vtype) {
    if (!session) return;
    try {
      const v = await client.studentViolation(session.exam_session_id, vtype);
      setViolations((prev) => [v, ...prev]);
    } catch {
      // ignore if session ended
    }
  }

  useEffect(() => {
    if (!session) return undefined;
    const triggerShadow = () => {
      if (typeof client.securitySuiteRedTeam === "function") {
        client.securitySuiteRedTeam("shadow_quarantine").catch(() => {});
      }
    };
    const onVis = () => {
      if (document.hidden) {
        recordViolation("visibility_hidden");
        triggerShadow();
      }
    };
    const onBlur = () => recordViolation("window_blur");
    const onFullscreen = () => {
      if (!document.fullscreenElement) recordViolation("fullscreen_exit");
    };
    const onKeyDown = (e) => {
      const k = String(e.key || "").toUpperCase();
      if (e.key === "PrintScreen") {
        e.preventDefault();
        recordViolation("printscreen_blocked");
        return;
      }
      if ((e.ctrlKey || e.metaKey) && ["C", "V", "X"].includes(k)) {
        e.preventDefault();
        recordViolation("clipboard_shortcut_blocked");
        return;
      }
      if (e.key === "F12" || ((e.ctrlKey || e.metaKey) && e.shiftKey && k === "I")) {
        e.preventDefault();
        recordViolation("devtools_shortcut");
        triggerShadow();
      }
    };
    document.addEventListener("visibilitychange", onVis);
    document.addEventListener("fullscreenchange", onFullscreen);
    window.addEventListener("blur", onBlur);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("visibilitychange", onVis);
      document.removeEventListener("fullscreenchange", onFullscreen);
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [session]);

  async function handleEndExam() {
    if (!session) return;
    try {
      const res = await client.studentEnd(session.exam_session_id);
      setSession(null);
      setQuestion(null);
      setViolations([]);
      setTerminatedMsg(
        `Exam terminated (${res.answered_count} answered). ${res.memory_note}${lastReceipt ? ` | HMAC-SHA256 Receipt: ${lastReceipt.slice(0, 24)}...` : ""}`
      );
    } catch (err) {
      setError(err.message);
    }
  }

  const activeQuestionKb = question
    ? (new Blob([JSON.stringify(question)]).size / 1024).toFixed(2)
    : "0.00";

  return (
    <div>
      {lockdown && (
        <div
          role="alert"
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 9999,
            background: "rgba(255, 255, 255, 0.96)",
            backdropFilter: "blur(20px)",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            textAlign: "center",
            padding: 32,
          }}
        >
          <div className="mono" style={{ fontSize: 12, letterSpacing: "0.18em", color: "var(--red)", marginBottom: 12 }}>
            REMOTE KILL-SWITCH ACTIVATED
          </div>
          <h1 style={{ margin: 0, fontSize: "clamp(28px, 4vw, 44px)", fontWeight: 700, letterSpacing: "-0.02em", color: "var(--text-primary)" }}>
            EXAM SUSPENDED — MEMORY WIPED
          </h1>
          <div className="mono" style={{ marginTop: 14, fontSize: 13, color: "var(--text-secondary)" }}>
            Active question buffer zeroed in browser & server RAM.
          </div>
        </div>
      )}
      <ErrorBanner message={error} onDismiss={() => setError("")} />
      {terminatedMsg && <div className="notice-bar">{terminatedMsg}</div>}

      {!session ? (
        <div className="panel" style={{ maxWidth: 460 }}>
          <div className="panel-header">
            <h2 className="panel-title">Student CBT Terminal Connect</h2>
            <StatusBadge tone="info">1 QUESTION STREAM</StatusBadge>
          </div>
          <form onSubmit={handleStart} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>Centre ID</label>
              <input className="input mono" value={centreId} onChange={(e) => setCentreId(e.target.value)} required />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>Seat ID</label>
              <input className="input mono" value={seatId} onChange={(e) => setSeatId(e.target.value)} required />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>Student ID</label>
              <input className="input mono" value={studentId} onChange={(e) => setStudentId(e.target.value)} required />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>Paper Variant</label>
              <select className="input" value={variant} onChange={(e) => setVariant(e.target.value)}>
                <option value="A">Paper A (Primary)</option>
                <option value="B">Paper B (Backup)</option>
              </select>
            </div>
            <button className="btn btn-primary" type="submit">Connect & Start Exam</button>
          </form>
        </div>
      ) : (
        <div
          onCopy={(e) => {
            e.preventDefault();
            recordViolation("copy_deterrent");
          }}
          onCut={(e) => {
            e.preventDefault();
            recordViolation("cut_deterrent");
          }}
          onPaste={(e) => {
            e.preventDefault();
            recordViolation("paste_deterrent");
          }}
          onContextMenu={(e) => {
            e.preventDefault();
            recordViolation("context_menu_deterrent");
          }}
          style={{ userSelect: "none" }}
        >
          <div
            className="mono"
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              padding: "8px 12px",
              marginBottom: 12,
              borderRadius: 12,
              border: "1px solid var(--border-subtle)",
              background: "var(--bg-surface)",
              fontSize: 11.5,
              color: "var(--text-primary)",
            }}
          >
            <span>KIOSK LOCKDOWN: ACTIVE</span>
            <span>Copy/Cut/Paste · Right-Click · PrintScreen · DevTools Blocked</span>
          </div>
          <div className="grid-4">
            <StatCard title="Session" value={session.seat_id} sub={session.centre_id} badgeTone="ok" badgeText="STREAMING" />
            <StatCard title="Progress" value={`${index + 1} / ${session.total_questions}`} sub="1 question streamed at a time" badgeTone="info" badgeText="NO FULL PAPER" />
            <StatCard title="Violations Logged" value={violations.length} sub="Blur / visibility / copy deterrents" badgeTone={violations.length > 0 ? "crit" : "ok"} badgeText="AUDITED" />
            <div className="panel" style={{ display: "flex", alignItems: "center", justifyContent: "center" }}>
              <button className="btn btn-danger" onClick={handleEndExam}>End Exam & Wipe RAM</button>
            </div>
          </div>

          {question && (
            <div className="panel" style={{ marginBottom: 14 }}>
              <div className="panel-header">
                <span className="mono" style={{ fontSize: 12 }}>Q{index + 1} ({question.question_id})</span>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  <StatusBadge tone="info">Browser Memory: {activeQuestionKb} KB (1 Question)</StatusBadge>
                  <StatusBadge tone="ok">Destroyed Keys: {destroyedKeys}</StatusBadge>
                  <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    WATERMARK: {question.watermark}
                  </span>
                </div>
              </div>
              <p style={{ fontSize: 15, margin: "8px 0 16px" }}>{question.question_text}</p>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {["A", "B", "C", "D"].map((opt) => (
                  <button
                    key={opt}
                    className={`btn ${question.selected_option === opt ? "btn-primary" : ""}`}
                    style={{ textAlign: "left" }}
                    onClick={() => handleSelectOption(opt)}
                  >
                    <span className="mono">{opt}.</span> {question[`option_${opt}`]}
                  </button>
                ))}
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", marginTop: 16 }}>
                <button className="btn" disabled={index <= 0} onClick={() => loadQuestion(session.exam_session_id, index - 1)}>
                  Previous
                </button>
                <button
                  className="btn btn-primary"
                  disabled={index >= session.total_questions - 1}
                  onClick={() => loadQuestion(session.exam_session_id, index + 1, true)}
                >
                  Next Question
                </button>
              </div>
            </div>
          )}
          <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
            Browser copy/context-menu deterrents cannot prevent external photography or screen recording.
          </div>
        </div>
      )}
    </div>
  );
}
