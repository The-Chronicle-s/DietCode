import React, { useEffect, useState } from "react";
import { Check, Copy, Lock } from "lucide-react";
import { ErrorBanner, LoadingState, StatCard, StatusBadge } from "../components/UI";

function CopyBtn({ value, label = "Copy" }) {
  const [copied, setCopied] = useState(false);
  if (!value) return null;
  return (
    <button
      type="button"
      className="btn"
      style={{ padding: "3px 8px", fontSize: 11, display: "inline-flex", alignItems: "center", gap: 4 }}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          // ignore
        }
      }}
      title={label}
    >
      {copied ? <Check size={12} /> : <Copy size={12} />}
      <span>{copied ? "Copied" : "Copy"}</span>
    </button>
  );
}

export function CentrePortalScreen({ client, onOpenStudent }) {
  const [centreNum, setCentreNum] = useState(1);
  const [centreUsername, setCentreUsername] = useState("centre_1");
  const [centrePassword, setCentrePassword] = useState("CentrePass!11");
  const [centreAuthed, setCentreAuthed] = useState(false);
  const [authedOperator, setAuthedOperator] = useState("");

  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [lockdown, setLockdown] = useState(false);

  const [onlineKey1, setOnlineKey1] = useState("");
  const [onlineKey2, setOnlineKey2] = useState("");
  const [onlineKey3, setOnlineKey3] = useState("");
  const [failureReason, setFailureReason] = useState("Paper A delivery error: corrupted bundle / network failure");

  const centreId = `CTR-${String(centreNum).padStart(3, "0")}`;

  async function load(cid = centreId) {
    setLoading(true);
    setError("");
    try {
      const res = await client.centreStatus(cid);
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (centreAuthed) {
      load(centreId);
    }
    setOnlineKey1("");
    setOnlineKey2("");
    setOnlineKey3("");
  }, [centreId, centreAuthed]);

  useEffect(() => {
    if (typeof client.subscribeSecurityEvents !== "function") return undefined;
    return client.subscribeSecurityEvents((evName, payload) => {
      if (evName === "kill_switch" || (evName === "connected" && payload?.lockdownActive)) {
        setLockdown(true);
      } else if (evName === "lockdown_cleared") {
        setLockdown(false);
      }
    });
  }, [client]);

  useEffect(() => {
    if (!centreAuthed || typeof client.subscribeEvents !== "function") return undefined;
    return client.subscribeEvents((ev) => {
      if (
        ["workflow_dispatched", "centre_verified", "centre_unlocked", "emergency_changed", "trustee_approved"].includes(
          ev?.event_type
        )
      ) {
        load(centreId);
      }
    });
  }, [client, centreId, centreAuthed]);

  async function handleCentreLogin(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: centreUsername.trim(),
          password: centrePassword,
        }),
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(payload.error || "Invalid centre credentials");
      }
      if (payload.centre_id && payload.centre_id !== centreId) {
        throw new Error(`Credentials belong to ${payload.centre_id}, not ${centreId}`);
      }
      setAuthedOperator(centreUsername.trim());
      setCentreAuthed(true);
      setNotice(`Centre credentials verified for ${centreId}.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyFull() {
    setBusy(true);
    setError("");
    try {
      const res = await client.centreVerifyFull(centreId);
      setNotice(
        `Verified ${centreId}: Paper A=${res.paper_a_verified}, Paper B=${res.paper_b_verified}, Encryption=${res.encryption_verified}.`
      );
      await load(centreId);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlockOnline(e) {
    e.preventDefault();
    const k1 = onlineKey1.trim();
    const k2 = onlineKey2.trim();
    const k3 = onlineKey3.trim();
    if (!k1 || !k2 || !k3) {
      setError("Enter all 3 keys before unlocking the paper for students.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await client.centreUnlockOnline(centreId, [k1, k2, k3]);
      setNotice(`3-of-5 Shamir keys verified for ${res.paper_id}. Ready to send to students.`);
      await load(centreId);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleReportPaperAError(e) {
    e.preventDefault();
    if (!failureReason.trim()) {
      setError("Enter the Paper A delivery error reason.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await client.reportCentreIncident(centreId, failureReason.trim());
      setNotice(`Paper A marked FAILED at ${centreId}. Authorise and send Paper B below.`);
      await load(centreId);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAuthorisePaperB() {
    setBusy(true);
    setError("");
    try {
      const reqId = `REQ-${centreId}-${Date.now()}`;
      await client.authoriseCentrePaperB(centreId, reqId);
      setNotice(`Paper B authorised for ${centreId}. Click "Send & Activate Paper B" to release.`);
      await load(centreId);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleActivatePaperB() {
    setBusy(true);
    setError("");
    try {
      const res = await client.activateCentrePaperB(centreId);
      setNotice(`Paper B (${res.paper_id}) activated in RAM for ${centreId}. Ready to send to students.`);
      await load(centreId);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleWipe() {
    setBusy(true);
    setError("");
    try {
      await client.centreWipe(centreId);
      setOnlineKey1("");
      setOnlineKey2("");
      setOnlineKey3("");
      setNotice(`RAM session wiped for ${centreId}.`);
      await load(centreId);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const em = data?.emergency_state || {};
  const paperAFailed = em.paper_a_status === "FAILED";
  const paperBStatus = em.paper_b_status || "STANDBY";
  const activeStudentVariant = em.active_variant === "B" ? "B" : "A";

  if (!centreAuthed) {
    return (
      <div style={{ maxWidth: 520, margin: "24px auto" }}>
        <ErrorBanner message={error} onDismiss={() => setError("")} />
        <div className="panel" style={{ padding: 24 }}>
          <div className="panel-header">
            <span className="panel-title" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Lock size={14} /> CENTRE CREDENTIALS
            </span>
            <StatusBadge tone="info">{centreId}</StatusBadge>
          </div>
          <form onSubmit={handleCentreLogin} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>
                Select Exam Centre (001–500)
              </label>
              <input
                type="number"
                min={1}
                max={500}
                className="input mono"
                value={centreNum}
                onChange={(e) => setCentreNum(Math.max(1, Math.min(500, Number(e.target.value) || 1)))}
                required
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>
                Centre Operator Username
              </label>
              <input
                className="input mono"
                value={centreUsername}
                onChange={(e) => setCentreUsername(e.target.value)}
                placeholder="centre_1 or admin"
                required
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>
                Centre Password
              </label>
              <input
                type="password"
                className="input mono"
                value={centrePassword}
                onChange={(e) => setCentrePassword(e.target.value)}
                placeholder="CentrePass!11"
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? "Verifying..." : `Authenticate ${centreId}`}
            </button>
          </form>
          <div className="mono" style={{ marginTop: 12, fontSize: 11, color: "var(--text-muted)" }}>
            CTR-001: centre_1 / CentrePass!11 · Admin override: admin / admin123
          </div>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <ErrorBanner message={error} onDismiss={() => setError("")} />
      {lockdown && (
        <div className="error-bar mono">
          CENTER LOCKDOWN ACTIVE — Remote Kill-Switch triggered by HQ. Student dispatch disabled.
        </div>
      )}
      {notice && <div className="notice-bar">{notice}</div>}

      {/* AUTHENTICATED CENTRE HEADER */}
      <div className="panel" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <strong className="mono" style={{ fontSize: 14 }}>{centreId}</strong>
          <StatusBadge tone="ok">OPERATOR: {authedOperator}</StatusBadge>
          {data?.dispatched && (
            <StatusBadge tone={data?.ram_session?.student_dispatch_enabled ? "ok" : "warn"}>
              {data?.ram_session?.student_dispatch_enabled ? "READY FOR STUDENTS" : "LOCKED"}
            </StatusBadge>
          )}
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="btn" disabled={busy} onClick={() => load(centreId)}>Refresh</button>
          <button
            className="btn"
            onClick={() => {
              setCentreAuthed(false);
              setData(null);
              setNotice("");
            }}
          >
            Switch / Lock Centre
          </button>
        </div>
      </div>

      {loading && !data ? (
        <LoadingState label={`Loading ${centreId} server state...`} />
      ) : !data?.dispatched ? (
        <div className="panel">
          <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
            No paper dispatched to {centreId} yet. Dispatch from Central Authority first.
          </div>
        </div>
      ) : (
        <>
          <div className="grid-4">
            <StatCard title="Centre" value={data.centre_id} sub={data.mode} badgeTone="info" badgeText={data.mode} />
            <StatCard
              title="Paper A"
              value={paperAFailed ? "FAILED" : data.paper_id ? "DELIVERED" : "PENDING"}
              sub={data.paper_id || "Not dispatched"}
              badgeTone={paperAFailed ? "crit" : data.paper_id ? "ok" : "warn"}
              badgeText={em.paper_a_status || "ACTIVE"}
            />
            <StatCard
              title="Paper B"
              value={paperBStatus}
              sub={data.paper_b_id || "Standby backup"}
              badgeTone={paperBStatus === "RELEASED" ? "ok" : paperBStatus === "AUTHORISED" ? "info" : "warn"}
              badgeText={paperBStatus}
            />
            <StatCard
              title="Student Gate"
              value={data.ram_session.student_dispatch_enabled ? "UNLOCKED" : "LOCKED"}
              sub={`Variant: Paper ${activeStudentVariant}`}
              badgeTone={data.ram_session.student_dispatch_enabled ? "ok" : "warn"}
              badgeText={data.ram_session.active ? "RAM ACTIVE" : "NO RAM"}
            />
          </div>

          {/* PAPER A PRIMARY DELIVERY & 3-KEY UNLOCK */}
          <div className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Paper A · Primary Delivery &amp; 3-Key Unlock</h2>
              <StatusBadge tone={paperAFailed ? "crit" : data.ram_session.student_dispatch_enabled ? "ok" : "warn"}>
                {paperAFailed
                  ? "PAPER A FAILED"
                  : data.ram_session.student_dispatch_enabled
                    ? "3 KEYS VERIFIED"
                    : "3 KEYS REQUIRED"}
              </StatusBadge>
            </div>

            <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 14 }}>
              <button className="btn" disabled={busy} onClick={handleVerifyFull}>Verify Packages</button>
              <button
                className="btn btn-primary"
                disabled={busy || lockdown || !data.ram_session.student_dispatch_enabled}
                onClick={() => onOpenStudent(centreId, activeStudentVariant)}
              >
                SEND TO STUDENTS (PAPER {activeStudentVariant})
              </button>
              <button className="btn" disabled={busy || !data.ram_session.active} onClick={handleWipe}>
                Wipe RAM
              </button>
            </div>

            {!paperAFailed && !data.ram_session.active && (
              <form
                onSubmit={handleUnlockOnline}
                style={{
                  padding: 14,
                  border: "1px solid var(--border-subtle)",
                  borderRadius: 14,
                  background: "var(--bg-secondary)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div className="mono" style={{ fontSize: 11.5, color: "var(--text-primary)", fontWeight: 600 }}>
                  ENTER 3 KEYS TO UNLOCK PAPER A FOR STUDENTS
                </div>
                <input
                  className="input mono"
                  placeholder="Key 1 (Centre Custodian)"
                  value={onlineKey1}
                  onChange={(e) => setOnlineKey1(e.target.value)}
                  disabled={busy || !data.paper_id}
                  required
                />
                <input
                  className="input mono"
                  placeholder="Key 2 (Observer — from Security Inspector)"
                  value={onlineKey2}
                  onChange={(e) => setOnlineKey2(e.target.value)}
                  disabled={busy || !data.paper_id}
                  required
                />
                <input
                  className="input mono"
                  placeholder="Key 3 (HQ / Trustee — from Trustee Approval)"
                  value={onlineKey3}
                  onChange={(e) => setOnlineKey3(e.target.value)}
                  disabled={busy || !data.paper_id}
                  required
                />
                <div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={busy || !data.paper_id || !onlineKey1.trim() || !onlineKey2.trim() || !onlineKey3.trim()}
                  >
                    {!data.paper_id ? "Awaiting Paper A" : "Unlock with 3 Keys"}
                  </button>
                </div>
                {(data.demo_shard_keys?.length >= 3 || data.centre_custodian_key) && (
                  <div style={{ marginTop: 4, paddingTop: 10, borderTop: "1px solid var(--border-subtle)", display: "flex", flexDirection: "column", gap: 6 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span className="mono" style={{ fontSize: 11, minWidth: 165, color: "var(--text-secondary)" }}>
                        Key 1 (Centre Custodian)
                      </span>
                      <input readOnly className="input mono" style={{ flex: 1, fontSize: 11, padding: "4px 8px" }} value={data.demo_shard_keys?.[0]?.key || data.centre_custodian_key || ""} />
                      <CopyBtn value={data.demo_shard_keys?.[0]?.key || data.centre_custodian_key || ""} label="Copy Key 1" />
                    </div>
                    {data.demo_shard_keys?.[1]?.key && (
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <span className="mono" style={{ fontSize: 11, minWidth: 165, color: "var(--text-secondary)" }}>
                          Key 2 (Observer)
                        </span>
                        <input readOnly className="input mono" style={{ flex: 1, fontSize: 11, padding: "4px 8px" }} value={data.demo_shard_keys[1].key} />
                        <CopyBtn value={data.demo_shard_keys[1].key} label="Copy Key 2" />
                      </div>
                    )}
                    {data.demo_shard_keys?.[2]?.key && (
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <span className="mono" style={{ fontSize: 11, minWidth: 165, color: "var(--text-secondary)" }}>
                          Key 3 (HQ / Trustee)
                        </span>
                        <input readOnly className="input mono" style={{ flex: 1, fontSize: 11, padding: "4px 8px" }} value={data.demo_shard_keys[2].key} />
                        <CopyBtn value={data.demo_shard_keys[2].key} label="Copy Key 3" />
                      </div>
                    )}
                  </div>
                )}
              </form>
            )}
          </div>

          {/* PAPER A DELIVERY ERROR -> SEND PAPER B */}
          <div className="panel" style={{ borderColor: paperAFailed ? "rgba(220, 38, 38, 0.35)" : undefined }}>
            <div className="panel-header">
              <h2 className="panel-title">Paper A Delivery Error → Emergency Paper B</h2>
              <StatusBadge tone={paperAFailed ? "crit" : "info"}>
                {paperAFailed ? `PAPER B: ${paperBStatus}` : "STANDBY"}
              </StatusBadge>
            </div>

            {!paperAFailed ? (
              <form onSubmit={handleReportPaperAError} style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <input
                  className="input mono"
                  style={{ flex: "1 1 280px" }}
                  value={failureReason}
                  onChange={(e) => setFailureReason(e.target.value)}
                  placeholder="Describe Paper A delivery error..."
                  required
                />
                <button type="submit" className="btn btn-danger" disabled={busy}>
                  Report Paper A Delivery Error
                </button>
              </form>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div className="error-bar mono" style={{ marginBottom: 0 }}>
                  Paper A failed at {centreId} ({em.failure_reason || "Delivery error reported"}). Send Paper B instead.
                </div>
                <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                  <button
                    className="btn"
                    disabled={busy || paperBStatus !== "STANDBY"}
                    onClick={handleAuthorisePaperB}
                  >
                    1. Authorise Paper B
                  </button>
                  <button
                    className="btn btn-primary"
                    disabled={busy || paperBStatus !== "AUTHORISED"}
                    onClick={handleActivatePaperB}
                  >
                    2. Send &amp; Activate Paper B
                  </button>
                  {paperBStatus === "RELEASED" && (
                    <button
                      className="btn btn-primary"
                      disabled={busy || lockdown || !data.ram_session.student_dispatch_enabled}
                      onClick={() => onOpenStudent(centreId, "B")}
                    >
                      SEND PAPER B TO STUDENTS
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
