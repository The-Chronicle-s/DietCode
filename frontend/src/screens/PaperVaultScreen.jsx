import React, { useEffect, useRef, useState } from "react";
import { ErrorBanner, LoadingState } from "../components/UI";

export function PaperVaultScreen({ client, user, onOpenCentre, onOpenTrustees }) {
  const [wf, setWf] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [statusA, setStatusA] = useState("idle"); // idle | generating | completed | failed
  const [statusB, setStatusB] = useState("idle");
  const [todayIsExamDay, setTodayIsExamDay] = useState(false);
  const [uploadSuccess, setUploadSuccess] = useState(null);
  const [error, setError] = useState("");
  const [validationErrors, setValidationErrors] = useState([]);
  const [validationTotalErrors, setValidationTotalErrors] = useState(0);
  const [dragOver, setDragOver] = useState(false);
  const [showUpload, setShowUpload] = useState(false);
  const [lockOverlayVisible, setLockOverlayVisible] = useState(false);
  const [countdownSeconds, setCountdownSeconds] = useState(600);
  const [timerRunning, setTimerRunning] = useState(false);
  const [remainingSeconds, setRemainingSeconds] = useState(600);
  const [autoSubmitNotice, setAutoSubmitNotice] = useState("");
  const fileInputRef = useRef(null);

  const isAdmin = user.role === "admin";
  const canStream = user.role === "admin" || user.role === "auditor";

  async function load() {
    if (!wf) setLoading(true);
    try {
      const wfRes = await client.workflowStatus();
      setWf(wfRes);
      setStatusA(wfRes?.batches?.A ? "completed" : "idle");
      setStatusB(wfRes?.batches?.B ? "completed" : "idle");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleAutoSubmitPaperA() {
    setBusy(true);
    setError("");
    try {
      const wfNow = await client.workflowStatus();
      await client.setReleaseTime(new Date().toISOString());
      if (!wfNow?.batches?.A) {
        setStatusA("generating");
        setTodayIsExamDay(true);
        await client.createPaper("A", true);
      }
      await client.dispatchCentres("A");
      await load();
      setAutoSubmitNotice("Exam timer reached 00:00 — Paper A generated and sent directly to Centres.");
      if (onOpenCentre) {
        setTimeout(() => onOpenCentre(), 1200);
      }
    } catch (err) {
      setStatusA("failed");
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!timerRunning) return undefined;
    const id = setInterval(() => {
      setRemainingSeconds((prev) => {
        if (prev <= 1) {
          clearInterval(id);
          setTimerRunning(false);
          handleAutoSubmitPaperA();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(id);
  }, [timerRunning]);

  useEffect(() => {
    if (!canStream || typeof client.subscribeCommandStream !== "function") return undefined;
    const refreshEvents = new Set([
      "vault_secured",
      "paper_generated",
      "trustee_approved",
      "quorum_verified",
      "papers_dispatched",
      "centre_verified",
      "schedule_updated",
      "paper_a_failed",
      "paper_b_authorised",
      "paper_b_released",
      "paper_b_activated",
    ]);
    const unsub = client.subscribeCommandStream({
      getLastSeqId: () => 0,
      onEvent: (evName, data) => {
        if (refreshEvents.has(evName) || refreshEvents.has(data?.event_type)) {
          load();
        }
      },
    });
    return () => unsub();
  }, [canStream]);

  useEffect(() => {
    if (!lockOverlayVisible) return undefined;
    const timer = setTimeout(() => setLockOverlayVisible(false), 2600);
    return () => clearTimeout(timer);
  }, [lockOverlayVisible]);

  async function handleCsvFile(file) {
    if (!file) return;
    setBusy(true);
    setError("");
    setValidationErrors([]);
    setValidationTotalErrors(0);
    setUploadSuccess(null);
    try {
      const text = await file.text();
      let summary;
      if (file.name.toLowerCase().endsWith(".json")) {
        const parsed = JSON.parse(text);
        await client.validateDataset(parsed, true);
        summary = await client.uploadDataset(parsed, true);
      } else {
        summary = await client.uploadCsv(text, file.name, true);
      }
      setUploadSuccess(summary);
      setShowUpload(false);
      await load();
      setLockOverlayVisible(true);
    } catch (err) {
      setError(err.message);
      if (err.validationReport?.errors) {
        setValidationErrors(err.validationReport.errors);
        setValidationTotalErrors(err.validationReport.total_errors ?? err.validationReport.errors.length);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleTrusteeApprove() {
    setBusy(true);
    setError("");
    try {
      await client.runDemoCeremony();
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreatePaper(variant) {
    const setStatus = variant === "A" ? setStatusA : setStatusB;
    setBusy(true);
    setError("");
    setStatus("generating");
    try {
      await client.generateBalancedPapers(500, variant, variant === "A" ? { todayIsExamDay } : {});
      setStatus("completed");
      await load();
    } catch (err) {
      setStatus("failed");
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSendToCentres(targetVar = "") {
    setBusy(true);
    setError("");
    try {
      await client.dispatchCentres(targetVar);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeclareAFailure() {
    const reason = window.prompt("Enter verified failure reason for Paper A (e.g. Confirmed leak / integrity failure):", "Confirmed Paper A integrity compromise");
    if (!reason || !reason.trim()) return;
    setBusy(true);
    setError("");
    try {
      await client.declarePaperAFailure(reason.trim());
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAuthoriseB() {
    const reqId = wf?.emergency_state?.replacement_request_id;
    if (!reqId || !window.confirm(`Authorise Paper B emergency replacement (${reqId})?`)) return;
    setBusy(true);
    setError("");
    try {
      await client.authorisePaperB(reqId);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleReleaseB() {
    if (!window.confirm("Release Paper B to examination centres and students?")) return;
    setBusy(true);
    setError("");
    try {
      await client.releasePaperB();
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && !wf) return <LoadingState label="Loading BLACK BOX..." />;

  const vs = wf?.vault_status;
  const cs = wf?.ceremony_status;
  const isSecured = Boolean(vs?.vaulted && vs?.verification_status === "VERIFIED");
  const hasA = Boolean(wf?.batches?.A) || statusA === "completed";
  const hasB = Boolean(wf?.batches?.B) || statusB === "completed";
  const dq = wf?.dispatch_quorum;
  const ds = wf?.dispatch_summary;
  const em = wf?.emergency_state;
  const paperAPolicy = wf?.paper_a_policy;
  const dispatchAuthorised = Boolean(dq?.quorum_met);
  const hasDispatched = Boolean(ds && ds.total > 0);
  const vaultSummary = uploadSuccess || vs;

  function labelForStatus(st, exists) {
    if (st === "generating") return "Generating...";
    if (st === "failed") return "Failed";
    if (exists || st === "completed") return "Completed";
    return "Pending";
  }

  return (
    <div style={{ minHeight: "calc(100vh - 110px)", display: "flex", flexDirection: "column", gap: 20 }}>
      {lockOverlayVisible && (
        <div
          className="blackbox-lock-overlay"
          onClick={() => setLockOverlayVisible(false)}
          role="status"
          aria-live="polite"
        >
          <div className="blackbox-lock-ring">
            <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="var(--blue)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <h1 className="blackbox-lock-title">BLACK BOX SECURITY LOCKED</h1>
          <div className="mono" style={{ marginTop: 14, fontSize: 13, letterSpacing: "0.14em", color: "var(--text-secondary)" }}>
            AES-256-GCM ENCRYPTED · VAULT VERIFIED
          </div>
          <button
            className="btn"
            style={{ marginTop: 28 }}
            onClick={(e) => {
              e.stopPropagation();
              setLockOverlayVisible(false);
            }}
          >
            Continue
          </button>
        </div>
      )}
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {/* STEP 1 — UPLOAD FILE */}
      {!isSecured || showUpload ? (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            handleCsvFile(e.dataTransfer?.files?.[0]);
          }}
          style={{
            flex: 1,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            padding: "56px 32px",
            background: "var(--bg-surface)",
            border: dragOver ? "1px dashed var(--blue)" : "1px dashed var(--border-subtle)",
            borderRadius: 12,
            textAlign: "center",
          }}
        >
          <h1 style={{ margin: "0 0 28px", fontSize: "clamp(28px, 4vw, 42px)", fontWeight: 700, letterSpacing: "-0.02em" }}>
            BLACK BOX SECURITY
          </h1>

          {isAdmin && (
            <div style={{ display: "flex", gap: 12, flexWrap: "wrap", justifyContent: "center" }}>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,.json"
                style={{ display: "none" }}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  handleCsvFile(f);
                }}
              />
              <button
                className="btn btn-primary"
                style={{ padding: "12px 24px", fontSize: 14 }}
                disabled={busy}
                onClick={() => fileInputRef.current?.click()}
              >
                {busy ? "Encrypting..." : "Choose CSV File"}
              </button>
              {isSecured && (
                <button className="btn" disabled={busy} onClick={() => setShowUpload(false)}>
                  Cancel
                </button>
              )}
            </div>
          )}

          {validationErrors.length > 0 && (
            <div
              style={{
                marginTop: 24,
                width: "100%",
                maxWidth: 720,
                padding: 14,
                textAlign: "left",
                border: "1px solid var(--red)",
                borderRadius: 8,
                background: "rgba(239, 68, 68, 0.08)",
              }}
            >
              <div style={{ fontSize: 12.5, fontWeight: 600, color: "var(--red)", marginBottom: 6 }}>
                Validation Errors ({validationErrors.length}{validationTotalErrors > validationErrors.length ? ` of ${validationTotalErrors}` : ""} shown):
              </div>
              <div className="mono" style={{ fontSize: 11.5, maxHeight: 160, overflowY: "auto" }}>
                {validationErrors.map((item, idx) => (
                  <div key={idx}>
                    Row {item.row} [{item.field}]: {item.error}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <>
          {/* LARGE CONFIRMATION */}
          <div
            style={{
              padding: "44px 32px",
              background: "var(--bg-surface)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 12,
              textAlign: "center",
            }}
          >
            <div className="mono" style={{ fontSize: 12, letterSpacing: "0.14em", color: "var(--blue)", marginBottom: 10 }}>
              BLACK BOX IS ACTIVE
            </div>
            <h1 style={{ margin: "0 0 12px", fontSize: "clamp(26px, 3.6vw, 40px)", fontWeight: 700, letterSpacing: "-0.02em" }}>
              BLACK BOX SECURITY LOCKED
            </h1>
            {vaultSummary && (
              <div
                className="mono"
                style={{
                  maxWidth: 720,
                  margin: "0 auto 18px",
                  padding: "12px 16px",
                  background: "var(--bg-secondary)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: 12,
                  fontSize: 12,
                  color: "var(--text-secondary)",
                  lineHeight: 1.6,
                }}
              >
                <div style={{ color: "var(--text-primary)", fontWeight: 700, marginBottom: 4 }}>
                  {vaultSummary.status_banner || "QUESTION BANK PROTECTED SUCCESSFULLY"}
                </div>
                <div>
                  File: {vaultSummary.source_filename || "question_bank.csv"} · Questions: {vaultSummary.total_questions ?? 0} · Topics: {vaultSummary.topics_count ?? 0} · Setters: {vaultSummary.setters_count ?? 0}
                </div>
                <div>
                  Encryption: {vaultSummary.encryption || "AES-256-GCM"} · Verification: {vaultSummary.verification_status || "VERIFIED"} · Fingerprint: {(vaultSummary.vault_fingerprint || "").slice(0, 16)}...
                </div>
              </div>
            )}
            {isAdmin && (
              <button className="btn" disabled={busy} onClick={() => setShowUpload(true)}>
                Upload New CSV
              </button>
            )}
          </div>

          {/* STEP 2 — CREATE PAPERS */}
          <div style={{ padding: 24, background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 18, flexWrap: "wrap", gap: 10 }}>
              <div className="mono" style={{ fontSize: 12, letterSpacing: "0.08em", color: "var(--text-secondary)" }}>
                STEP 2 — CREATE PAPERS
              </div>
              {!cs?.locked && isAdmin && (
                <button className="btn btn-primary" disabled={busy} onClick={handleTrusteeApprove}>
                  Approve Trustee Quorum (3-of-5)
                </button>
              )}
            </div>

            <div className="grid-2" style={{ gap: 18 }}>
              <div style={{ padding: 28, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 10, textAlign: "center" }}>
                <div style={{ fontSize: 22, fontWeight: 600, marginBottom: 8 }}>PAPER A</div>
                <div className="mono" style={{ fontSize: 12, color: statusA === "failed" ? "var(--red)" : hasA ? "var(--blue)" : "var(--text-secondary)", marginBottom: 10 }}>
                  {labelForStatus(statusA, hasA)}
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 14 }}>
                  {hasA
                    ? `Generated (${wf?.batches?.A?.centre_count ?? 500} centres) · Duplicate generation locked`
                    : `Exam-day only (within ${paperAPolicy?.window_hours ?? 4}h of ${paperAPolicy?.release_time_iso || wf?.release_time_iso || "scheduled exam"})`}
                </div>
                {isAdmin && (
                  <label
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 8,
                      fontSize: 12.5,
                      fontWeight: 600,
                      color: (hasA || todayIsExamDay) ? "var(--blue)" : "var(--text-secondary)",
                      marginBottom: 16,
                      cursor: hasA ? "default" : "pointer",
                      userSelect: "none",
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={hasA || todayIsExamDay}
                      disabled={busy || hasA}
                      onChange={(e) => setTodayIsExamDay(e.target.checked)}
                    />
                    TODAY IS EXAM DAY
                  </label>
                )}
                {isAdmin && (
                  <div>
                    <button
                      className="btn btn-primary"
                      style={{ padding: "12px 24px", fontSize: 14 }}
                      disabled={busy || !cs?.locked || !todayIsExamDay || hasA}
                      onClick={() => handleCreatePaper("A")}
                    >
                      {hasA ? "PAPER A GENERATED" : "CREATE PAPER A"}
                    </button>
                  </div>
                )}
              </div>

              <div style={{ padding: 28, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 10, textAlign: "center" }}>
                <div style={{ fontSize: 22, fontWeight: 600, marginBottom: 8 }}>PAPER B (BACKUP)</div>
                <div className="mono" style={{ fontSize: 12, color: statusB === "failed" ? "var(--red)" : hasB ? "var(--blue)" : "var(--text-secondary)", marginBottom: 10 }}>
                  {labelForStatus(statusB, hasB)}
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 18 }}>
                  {hasB
                    ? `Standby ready (${wf?.batches?.B?.centre_count ?? 500} centres) · Auto-fallback only (not manually sent)`
                    : "Pre-generate Paper B in advance (auto-fallback if Paper A fails)"}
                </div>
                {isAdmin && (
                  <button
                    className="btn btn-primary"
                    style={{ padding: "12px 24px", fontSize: 14 }}
                    disabled={busy || !cs?.locked}
                    onClick={() => handleCreatePaper("B")}
                  >
                    CREATE PAPER B
                  </button>
                )}
              </div>
            </div>

            {/* PRE-AUTHORIZATION + EXAM COUNTDOWN -> AUTO-GENERATE & SEND TO CENTRE */}
            {isAdmin && (
              <div
                style={{
                  marginTop: 18,
                  padding: 18,
                  background: "var(--bg-secondary)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: 12,
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 14,
                }}
              >
                <div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>
                    1. TRUSTEE AUTHORIZATION ({dq?.paper_a?.current ?? 0}/3) → 2. EXAM COUNTDOWN → SEND TO CENTRE
                  </div>
                  <div style={{ fontSize: 14, fontWeight: 600, color: "var(--text-primary)" }}>
                    {!dq?.paper_a?.quorum_met
                      ? "Get Trustee Authorization (3/3) first before starting the exam countdown"
                      : timerRunning
                        ? `Countdown active: ${String(Math.floor(remainingSeconds / 60)).padStart(2, "0")}:${String(remainingSeconds % 60).padStart(2, "0")} — Paper A will auto-generate & send to Centres`
                        : "Authorized (3/3) — Start countdown to generate Paper A and send directly to Centres"}
                  </div>
                  {autoSubmitNotice && (
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--blue)", marginTop: 6 }}>
                      {autoSubmitNotice}
                    </div>
                  )}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  {!dq?.paper_a?.quorum_met && onOpenTrustees && (
                    <button type="button" className="btn btn-primary" disabled={busy || !cs?.locked} onClick={onOpenTrustees}>
                      Request Trustee Authorization ({dq?.paper_a?.current ?? 0}/3)
                    </button>
                  )}
                  <select
                    className="select mono"
                    style={{ width: 150 }}
                    disabled={timerRunning || busy || !dq?.paper_a?.quorum_met}
                    value={countdownSeconds}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setCountdownSeconds(val);
                      setRemainingSeconds(val);
                    }}
                  >
                    <option value={600}>10 Minutes (600s)</option>
                    <option value={30}>30 Seconds (Demo)</option>
                    <option value={5}>5 Seconds (Quick)</option>
                  </select>
                  {!timerRunning ? (
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy || !cs?.locked || !dq?.paper_a?.quorum_met}
                      onClick={() => {
                        setAutoSubmitNotice("");
                        setRemainingSeconds(countdownSeconds);
                        setTimerRunning(true);
                      }}
                    >
                      Exam is in {countdownSeconds >= 60 ? `${Math.round(countdownSeconds / 60)} Minutes` : `${countdownSeconds}s`}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={() => {
                        setTimerRunning(false);
                        setRemainingSeconds(countdownSeconds);
                      }}
                    >
                      Cancel Timer ({String(Math.floor(remainingSeconds / 60)).padStart(2, "0")}:{String(remainingSeconds % 60).padStart(2, "0")})
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* STEP 3 — CENTRE DISTRIBUTION */}
          <div
            style={{
              padding: 28,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 12,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 16 }}>
              <div className="mono" style={{ fontSize: 12, letterSpacing: "0.08em", color: "var(--text-secondary)" }}>
                STEP 3 — CENTRE DISTRIBUTION
              </div>
              <div className="mono" style={{ fontSize: 11.5, color: dispatchAuthorised ? "var(--blue)" : "var(--text-secondary)" }}>
                {!hasA || !hasB
                  ? "AWAITING PAPER A & PAPER B GENERATION"
                  : dispatchAuthorised
                    ? "TRUSTEE QUORUM VERIFIED — DISPATCH AUTHORISED"
                    : `AWAITING TRUSTEE APPROVAL — ${dq?.remaining ?? 3} REQUIRED`}
              </div>
            </div>

            <div className="grid-2" style={{ gap: 14, marginBottom: 18 }}>
              <div style={{ padding: 16, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 8 }}>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>PAPER A STATUS</div>
                <div style={{ fontSize: 14, fontWeight: 600, color: hasA ? "var(--blue)" : "var(--text-secondary)" }}>
                  Generation: {labelForStatus(statusA, hasA)} {hasA ? `(${wf?.batches?.A?.centre_count ?? 500} centres)` : ""}
                </div>
                <div className="mono" style={{ fontSize: 12, color: dq?.paper_a?.quorum_met ? "var(--blue)" : "var(--text-secondary)", marginTop: 4 }}>
                  Trustee Approval: {dq?.paper_a?.current ?? 0}/3 ({dq?.paper_a?.quorum_met ? "QUORUM VERIFIED" : hasA ? "AWAITING APPROVAL" : "NOT GENERATED"})
                </div>
              </div>

              <div style={{ padding: 16, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 8 }}>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>PAPER B STATUS</div>
                <div style={{ fontSize: 14, fontWeight: 600, color: hasB ? "var(--blue)" : "var(--text-secondary)" }}>
                  Generation: {labelForStatus(statusB, hasB)} {hasB ? `(${wf?.batches?.B?.centre_count ?? 500} centres)` : ""}
                </div>
                <div className="mono" style={{ fontSize: 12, color: dq?.paper_b?.quorum_met ? "var(--blue)" : "var(--text-secondary)", marginTop: 4 }}>
                  Trustee Approval: {dq?.paper_b?.current ?? 0}/3 ({dq?.paper_b?.quorum_met ? "QUORUM VERIFIED" : hasB ? "AWAITING APPROVAL" : "NOT GENERATED"})
                </div>
              </div>
            </div>

            <div style={{ padding: 16, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 8, marginBottom: 18 }}>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>
                ACTUAL DISPATCH & CENTRE VERIFICATION
              </div>
              {hasDispatched ? (
                <div className="mono" style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.6 }}>
                  Dispatched Centres: {ds.total} (Online: {ds.online ?? 0}, Offline: {ds.offline ?? 0}) · Acknowledged: {ds.acknowledged ?? 0} · Pending: {ds.pending ?? 0} · Failed: {ds.failed ?? 0}
                  <br />
                  Centre Verified (Merkle + Crypto): {ds.verified ?? 0}/{ds.total} · Released: {ds.released ?? 0}/{ds.total} · Paper A: {em?.paper_a_status || "ACTIVE"} · Paper B: {em?.paper_b_status || "STANDBY"}
                </div>
              ) : (
                <div className="mono" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  Not Dispatched (0 centres) · Centre Verified: 0 · Pending: 0 · Failed: 0
                </div>
              )}
            </div>

            {hasDispatched && (wf?.observer_custodian_key || wf?.hq_custodian_key) && (
              <div style={{ padding: 14, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 12, marginBottom: 16, display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  CENTRAL AUTHORITY KEYS (COPY FOR CENTRE UNLOCK)
                </div>
                {wf?.observer_custodian_key && (
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="mono" style={{ fontSize: 11, minWidth: 160, color: "var(--text-secondary)" }}>Key 2 (Observer)</span>
                    <input readOnly className="input mono" style={{ flex: 1, fontSize: 11, padding: "4px 8px" }} value={wf.observer_custodian_key} />
                    <button type="button" className="btn" style={{ padding: "4px 10px", fontSize: 11 }} onClick={() => navigator.clipboard?.writeText(wf.observer_custodian_key)}>
                      Copy Key 2
                    </button>
                  </div>
                )}
                {wf?.hq_custodian_key && (
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="mono" style={{ fontSize: 11, minWidth: 160, color: "var(--text-secondary)" }}>Key 3 (HQ / Trustee)</span>
                    <input readOnly className="input mono" style={{ flex: 1, fontSize: 11, padding: "4px 8px" }} value={wf.hq_custodian_key} />
                    <button type="button" className="btn" style={{ padding: "4px 10px", fontSize: 11 }} onClick={() => navigator.clipboard?.writeText(wf.hq_custodian_key)}>
                      Copy Key 3
                    </button>
                  </div>
                )}
              </div>
            )}

            <div style={{ display: "flex", gap: 12, justifyContent: "center", flexWrap: "wrap" }}>
              {isAdmin && (
                <>
                  <button
                    className="btn btn-primary"
                    disabled={busy || !hasA || !dq?.paper_a?.quorum_met}
                    onClick={() => handleSendToCentres("A")}
                  >
                    {busy ? "Sending..." : "DISPATCH PAPER A"}
                  </button>
                  {hasA && hasB && dispatchAuthorised && (
                    <button
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => handleSendToCentres("")}
                    >
                      SEND BOTH TO CENTRES
                    </button>
                  )}
                </>
              )}
              {!dispatchAuthorised && onOpenTrustees && (
                <button className="btn" onClick={onOpenTrustees}>
                  Open Trustee Control
                </button>
              )}
              {onOpenCentre && (
                <button className="btn" onClick={onOpenCentre}>
                  Open Centre Server
                </button>
              )}
            </div>

            {hasDispatched && isAdmin && (
              <div style={{ marginTop: 16, display: "flex", gap: 10, justifyContent: "center", flexWrap: "wrap" }}>
                {em?.paper_a_status === "ACTIVE" && (
                  <button className="btn" disabled={busy} onClick={handleDeclareAFailure}>
                    DECLARE PAPER A FAILURE
                  </button>
                )}
                {em?.paper_b_status === "REQUESTED" && (
                  <button className="btn btn-primary" disabled={busy} onClick={handleAuthoriseB}>
                    AUTHORISE PAPER B REPLACEMENT
                  </button>
                )}
                {em?.paper_b_status === "AUTHORISED" && (
                  <button className="btn btn-primary" disabled={busy} onClick={handleReleaseB}>
                    RELEASE PAPER B
                  </button>
                )}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
