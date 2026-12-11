import React, { useEffect, useState } from "react";
import { DataTable, ErrorBanner, LoadingState, StatusBadge } from "../components/UI";

const QUORUM_STEPS = [0, 1, 2, 3];

export function TrusteeControlScreen({ client, user }) {
  const [variant, setVariant] = useState("A");
  const [paperId, setPaperId] = useState("DISPATCH_BATCH_A");
  const [data, setData] = useState(null);
  const [approvalCode, setApprovalCode] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [devCodes, setDevCodes] = useState(null);
  const [copiedCodeId, setCopiedCodeId] = useState("");
  const [dispatchInfo, setDispatchInfo] = useState("");

  async function load(pid = paperId, v = variant, autoSelectReady = false) {
    if (!data) setLoading(true);
    setError("");
    try {
      const res = await client.trusteeStatus(pid, v);
      if (autoSelectReady && v === "A" && !res?.paper_a_quorum?.ready_for_approval && res?.paper_b_quorum?.ready_for_approval) {
        setVariant("B");
        setPaperId("DISPATCH_BATCH_B");
        const resB = await client.trusteeStatus("DISPATCH_BATCH_B", "B");
        setData(resB);
        return;
      }
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load("DISPATCH_BATCH_A", "A", true);
    if (user.role === "admin" && typeof client.trusteeDevCodes === "function") {
      client.trusteeDevCodes().then(setDevCodes).catch(() => setDevCodes(null));
    }
  }, [user.role]);

  useEffect(() => {
    const canStream = user.role === "admin" || user.role === "auditor";
    if (canStream && typeof client.subscribeCommandStream === "function") {
      return client.subscribeCommandStream({
        getLastSeqId: () => 0,
        onEvent: (evName, payload) => {
          const et = payload?.event_type || evName;
          if (["paper_generated", "trustee_approved", "quorum_verified", "previous_approvals_invalidated"].includes(et)) {
            load(paperId, variant);
          }
        },
      });
    }
    const id = setInterval(() => load(paperId, variant), 15000);
    return () => clearInterval(id);
  }, [user.role, paperId, variant]);

  function switchVariant(nextVar) {
    setVariant(nextVar);
    const nextPid = nextVar === "B" ? "DISPATCH_BATCH_B" : "DISPATCH_BATCH_A";
    setPaperId(nextPid);
    setNotice("");
    load(nextPid, nextVar);
  }

  async function handleApprove(e) {
    if (e) e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const targetPid = variant === "B" ? "DISPATCH_BATCH_B" : "DISPATCH_BATCH_A";
      const res = await client.trusteeApprove(targetPid, variant, approvalCode);
      setApprovalCode("");
      setNotice(`Verified approval recorded for ${res.trustee_id} (Paper ${variant}: ${Math.min(res.current_approvals ?? 0, 3)}/3).`);
      await load(targetPid, variant);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDispatchToCentres(targetVar = variant) {
    setBusy(true);
    setError("");
    setDispatchInfo("");
    try {
      const res = await client.dispatchCentres(targetVar);
      setDispatchInfo(`Dispatched Paper ${targetVar} to ${res.total_dispatched} centres (${res.online_count} online, ${res.offline_count} offline).`);
      await load(paperId, variant);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) return <LoadingState label="Loading TRUSTEE APPROVAL..." />;

  const currentCount = Math.min(data?.current_approvals || 0, 3);
  const quorumMet = Boolean(data?.quorum_met);
  const canApprove = user.role === "admin" || user.role === "trustee";
  const qaReady = Boolean(data?.paper_a_quorum?.ready_for_approval);
  const qbReady = Boolean(data?.paper_b_quorum?.ready_for_approval);
  const selectedReady = variant === "B" ? qbReady : qaReady;
  const bothQuorumsMet = Boolean(data?.paper_a_quorum?.quorum_met && data?.paper_b_quorum?.quorum_met);

  return (
    <div style={{ maxWidth: 960, margin: "0 auto", display: "flex", flexDirection: "column", gap: 18 }}>
      <ErrorBanner message={error} onDismiss={() => setError("")} />
      {notice && (
        <div
          className="mono"
          style={{
            padding: "10px 14px",
            background: "var(--bg-surface)",
            border: "1px solid var(--border-subtle)",
            borderRadius: 12,
            fontSize: 12,
            color: "var(--text-primary)",
          }}
        >
          {notice}
        </div>
      )}

      {/* HEADER */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 700, letterSpacing: "-0.02em" }}>
            TRUSTEE APPROVAL
          </h1>
          <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginTop: 4 }}>
            Paper {variant} · Independent 3-of-5 Quorum Gate
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <button
            className={`btn ${variant === "A" ? "btn-primary" : ""}`}
            disabled={busy}
            onClick={() => switchVariant("A")}
          >
            PAPER A ({Math.min(data?.paper_a_quorum?.current ?? 0, 3)}/3)
          </button>
          <button
            className={`btn ${variant === "B" ? "btn-primary" : ""}`}
            disabled={busy}
            onClick={() => switchVariant("B")}
          >
            PAPER B ({Math.min(data?.paper_b_quorum?.current ?? 0, 3)}/3)
          </button>
          <button className="btn" disabled={busy} onClick={() => load(paperId, variant)}>
            Refresh
          </button>
        </div>
      </div>

      {data && (
        <>
          {/* QUORUM PROGRESS: 0/3 -> 1/3 -> 2/3 -> 3/3 */}
          <div
            style={{
              padding: "22px 24px",
              background: "var(--bg-surface)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 10,
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 16,
            }}
          >
            <div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 10 }}>
                PAPER {variant} QUORUM PROGRESS
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                {QUORUM_STEPS.map((step, idx) => {
                  const active = currentCount === step;
                  const reached = currentCount >= step && step > 0;
                  return (
                    <React.Fragment key={step}>
                      <span
                        className="mono"
                        style={{
                          padding: "6px 12px",
                          borderRadius: 6,
                          fontSize: 13,
                          fontWeight: 700,
                          border: active
                            ? "1px solid var(--blue)"
                            : reached
                              ? "1px solid var(--border-strong)"
                              : "1px solid var(--border-subtle)",
                          background: active
                            ? "var(--bg-elevated)"
                            : "var(--bg-secondary)",
                          color: active || reached ? "var(--text-primary)" : "var(--text-secondary)",
                        }}
                      >
                        {step}/3
                      </span>
                      {idx < QUORUM_STEPS.length - 1 && (
                        <span className="mono" style={{ color: "var(--text-muted)", fontSize: 13 }}>
                          →
                        </span>
                      )}
                    </React.Fragment>
                  );
                })}
              </div>
            </div>
            <StatusBadge tone={quorumMet ? "ok" : "warn"}>
              {quorumMet ? "QUORUM VERIFIED" : "AWAITING QUORUM"}
            </StatusBadge>
          </div>

          {/* DISPATCH READINESS BANNER */}
          <div
            style={{
              padding: "14px 18px",
              background: "var(--bg-surface)",
              border: bothQuorumsMet ? "1px solid var(--blue)" : "1px solid var(--border-subtle)",
              borderRadius: 14,
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 12,
            }}
          >
            <div className="mono" style={{ fontSize: 12, color: (quorumMet || bothQuorumsMet) ? "var(--text-primary)" : "var(--text-secondary)" }}>
              {dispatchInfo
                ? dispatchInfo
                : quorumMet
                  ? `Paper ${variant} quorum verified (3/3) — Ready to dispatch Paper ${variant} to all 500 centres.`
                  : !selectedReady
                    ? `Paper ${variant} is not generated yet. Generate it in BLACK BOX first.`
                    : `Paper ${variant} requires ${3 - currentCount} more distinct trustee approval(s).`}
            </div>
            {quorumMet && user.role === "admin" && (
              <button className="btn btn-primary" disabled={busy} onClick={() => handleDispatchToCentres(variant)}>
                {busy ? "Dispatching..." : `DISPATCH PAPER ${variant} TO CENTRES`}
              </button>
            )}
          </div>

          {/* CODE INPUT */}
          {canApprove && (
            <form
              onSubmit={handleApprove}
              style={{
                padding: 20,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
                borderRadius: 10,
                display: "flex",
                gap: 10,
                alignItems: "center",
                flexWrap: "wrap",
              }}
            >
              <input
                type="password"
                className="input mono"
                style={{ flex: 1, minWidth: 240 }}
                placeholder={selectedReady ? "Enter unique trustee approval code" : `Generate Paper ${variant} in BLACK BOX first`}
                value={approvalCode}
                disabled={busy || !selectedReady}
                onChange={(e) => setApprovalCode(e.target.value)}
                aria-label="Trustee Approval Code"
              />
              <button
                type="submit"
                className="btn btn-primary"
                disabled={busy || !selectedReady || (user.role === "admin" && !approvalCode.trim())}
              >
                {busy ? "Verifying..." : "Verify & Approve"}
              </button>
            </form>
          )}

          {/* FIVE REGISTERED TRUSTEES */}
          <div className="panel" style={{ background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)" }}>
            <div className="panel-header">
              <h2 className="panel-title">Registered Trustees (5)</h2>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                {currentCount}/3 Approved
              </span>
            </div>
            <DataTable
              rows={(data.trustees || []).slice(0, 5)}
              columns={[
                {
                  key: "trustee_id",
                  label: "Trustee",
                  render: (r) => (
                    <span className="mono">
                      {r.trustee_id} <span style={{ color: "var(--text-muted)" }}>({r.username})</span>
                    </span>
                  ),
                },
                {
                  key: "approval_status",
                  label: "Status",
                  render: (r) => (
                    <StatusBadge tone={r.approval_status === "APPROVED" ? "ok" : "warn"}>
                      {r.approval_status || (r.approved ? "APPROVED" : "PENDING")}
                    </StatusBadge>
                  ),
                },
                {
                  key: "approved_at",
                  label: "Approved At",
                  render: (r) => (
                    <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {r.approved_at ? r.approved_at.slice(0, 19).replace("T", " ") + "Z" : "—"}
                    </span>
                  ),
                },
              ]}
            />
          </div>
          {/* ADMIN-ONLY LOCAL DEV TRUSTEE CODES */}
          {user.role === "admin" && devCodes && (
            <div className="panel" style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
              <div className="panel-header" style={{ flexWrap: "wrap", gap: 8 }}>
                <div>
                  <h2 className="panel-title">LOCAL DEV TRUSTEE CODES (ADMIN ONLY)</h2>
                  <div className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)", marginTop: 2 }}>
                    {devCodes.warning || "ADMINISTRATOR-ONLY LOCAL DEVELOPMENT TRUSTEE CODES — NOT FOR PRODUCTION"}
                  </div>
                </div>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {(devCodes.trustees || []).map((t) => (
                  <div key={t.trustee_id} style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className="mono" style={{ fontSize: 12, minWidth: 150 }}>
                      {t.trustee_id} ({t.username})
                    </span>
                    {t.configured ? (
                      <>
                        <input
                          readOnly
                          className="input mono"
                          style={{ flex: 1, minWidth: 160, padding: "5px 8px", fontSize: 12 }}
                          value={t.code}
                        />
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "5px 10px", fontSize: 11.5 }}
                          onClick={async () => {
                            try {
                              await navigator.clipboard.writeText(t.code);
                              setCopiedCodeId(t.trustee_id);
                              setTimeout(() => setCopiedCodeId((p) => (p === t.trustee_id ? "" : p)), 1500);
                            } catch {
                              // ignore
                            }
                          }}
                        >
                          {copiedCodeId === t.trustee_id ? "COPIED" : "COPY"}
                        </button>
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "5px 10px", fontSize: 11.5 }}
                          onClick={() => setApprovalCode(t.code)}
                        >
                          Use
                        </button>
                      </>
                    ) : (
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--red)" }}>
                        NOT CONFIGURED — {t.setup_hint}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
          {data.hq_custodian_key && (
            <div className="panel" style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
              <div className="panel-header">
                <span className="panel-title">CENTRE UNLOCK — KEY 3 (HQ / TRUSTEE CUSTODIAN)</span>
                <StatusBadge tone="info">DISPATCHED</StatusBadge>
              </div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 10 }}>
                Provide this HQ Custodian Key to the Exam Centre Server along with Key 1 (Centre) and Key 2 (Observer) to unlock the paper for students.
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <input readOnly className="input mono" style={{ flex: 1, fontSize: 11.5 }} value={data.hq_custodian_key} />
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(data.hq_custodian_key);
                      setCopiedCodeId("HQ_KEY_3");
                      setTimeout(() => setCopiedCodeId((p) => (p === "HQ_KEY_3" ? "" : p)), 1500);
                    } catch {
                      // ignore
                    }
                  }}
                >
                  {copiedCodeId === "HQ_KEY_3" ? "COPIED" : "COPY KEY 3"}
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
