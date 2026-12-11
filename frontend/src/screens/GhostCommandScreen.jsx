import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  ConfirmDialog,
  DataTable,
  ErrorBanner,
  EventTimeline,
  LoadingState,
  StatCard,
  StatusBadge,
} from "../components/UI.jsx";

function toneForStatus(status) {
  const s = String(status || "").toUpperCase();
  if (["VERIFIED", "ACTIVE", "ONLINE", "CONNECTED", "COMPLETED", "SUCCESS", "RELEASED", "READY", "DELIVERED", "SECURED", "LIVE", "LOW"].includes(s)) {
    return "ok";
  }
  if (["FAILED", "CRITICAL", "HIGH", "REVOKED", "BLOCKED", "COMPROMISED", "OFFLINE"].includes(s)) {
    return "crit";
  }
  if (["PENDING", "REQUESTED", "AUTHORISED", "MEDIUM", "AWAITING_QUORUM", "RECONNECTING", "NOT_GENERATED", "NOT_UPLOADED", "UNKNOWN"].includes(s)) {
    return "warn";
  }
  return "info";
}

export function GhostCommandScreen({ client }) {
  const [overview, setOverview] = useState(null);
  const [centresData, setCentresData] = useState({ total: 0, offset: 0, limit: 25, centres: [] });
  const [search, setSearch] = useState("");
  const [filterMode, setFilterMode] = useState("all");
  const [offset, setOffset] = useState(0);
  const limit = 25;

  const [selectedCentreId, setSelectedCentreId] = useState(null);
  const [centreDetail, setCentreDetail] = useState(null);
  const [centreDetailLoading, setCentreDetailLoading] = useState(false);
  const [incidentReason, setIncidentReason] = useState("Confirmed Paper A integrity incident at centre");
  const [actionBusy, setActionBusy] = useState(false);
  const [actionMessage, setActionMessage] = useState("");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [pendingAction, setPendingAction] = useState(null);
  const [lastUpdated, setLastUpdated] = useState("");
  const [streamStatus, setStreamStatus] = useState("RECONNECTING");
  const [liveFeed, setLiveFeed] = useState([]);
  const lastSeqRef = useRef(0);
  const seenEventIdsRef = useRef(new Set());

  const loadOverview = useCallback(async () => {
    const ov = await client.commandOverview();
    setOverview(ov);
    if (typeof ov?.latest_seq_id === "number" && ov.latest_seq_id > lastSeqRef.current) {
      lastSeqRef.current = ov.latest_seq_id;
    }
    if (Array.isArray(ov?.live_events)) {
      for (const ev of ov.live_events) {
        if (ev?.event_id) seenEventIdsRef.current.add(ev.event_id);
      }
      setLiveFeed(ov.live_events);
    }
    setLastUpdated(new Date().toLocaleTimeString());
  }, [client]);

  const loadCentres = useCallback(async () => {
    const res = await client.commandCentres(offset, limit, search, filterMode);
    setCentresData(res);
  }, [client, offset, limit, search, filterMode]);

  const loadCentreDetail = useCallback(
    async (cid) => {
      if (!cid) return;
      setCentreDetailLoading(true);
      try {
        const res = await client.commandCentreTimeline(cid);
        setCentreDetail(res);
      } catch (e) {
        setError(e.message);
      } finally {
        setCentreDetailLoading(false);
      }
    },
    [client]
  );

  const loadAll = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setError("");
      try {
        await Promise.all([loadOverview(), loadCentres()]);
        if (selectedCentreId) {
          const detail = await client.commandCentreTimeline(selectedCentreId);
          setCentreDetail(detail);
        }
      } catch (e) {
        setError(e.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [loadOverview, loadCentres, selectedCentreId, client]
  );

  useEffect(() => {
    loadAll(false);
  }, [loadAll]);

  // Real-time SSE subscription with automatic Last-Event-ID replay & deduplication
  useEffect(() => {
    if (typeof client.subscribeCommandStream !== "function") return undefined;
    const unsubscribe = client.subscribeCommandStream({
      getLastSeqId: () => lastSeqRef.current,
      onStatus: (st) => setStreamStatus(st),
      onEvent: (evName, data) => {
        if (evName === "connected") {
          setStreamStatus("LIVE");
          if (typeof data?.latest_seq_id === "number" && data.latest_seq_id > lastSeqRef.current) {
            lastSeqRef.current = data.latest_seq_id;
          }
          loadAll(true);
          return;
        }
        if (evName === "live_update" && data?.event_id) {
          if (seenEventIdsRef.current.has(data.event_id)) return;
          seenEventIdsRef.current.add(data.event_id);
          if (typeof data.seq_id === "number" && data.seq_id > lastSeqRef.current) {
            lastSeqRef.current = data.seq_id;
          }
          setLiveFeed((prev) => [data, ...prev].slice(0, 30));
          loadAll(true);
        }
      },
    });
    return unsubscribe;
  }, [client, loadAll]);

  // Fallback polling when SSE is not LIVE (and safety-net sync every 15s)
  useEffect(() => {
    const intervalMs = streamStatus === "LIVE" ? 15000 : 4000;
    const id = setInterval(() => {
      loadAll(true);
    }, intervalMs);
    return () => clearInterval(id);
  }, [loadAll, streamStatus]);

  const handleSelectCentre = async (cid) => {
    setSelectedCentreId(cid);
    setActionMessage("");
    await loadCentreDetail(cid);
  };

  const handleReportIncident = async () => {
    if (!selectedCentreId) return;
    setActionBusy(true);
    setError("");
    setActionMessage("");
    try {
      const res = await client.reportCentreIncident(selectedCentreId, incidentReason.trim() || "Paper A incident reported");
      setActionMessage(
        `Paper A marked FAILED at ${selectedCentreId}. Replacement request ${res.replacement_request_id || ""} created.`
      );
      await loadAll(true);
    } catch (e) {
      setError(e.message);
    } finally {
      setActionBusy(false);
    }
  };

  const handleAuthorisePaperB = async () => {
    if (!selectedCentreId) return;
    const reqId = centreDetail?.emergency_state?.replacement_request_id || "";
    setActionBusy(true);
    setError("");
    setActionMessage("");
    try {
      const res = await client.authoriseCentrePaperB(selectedCentreId, reqId);
      setActionMessage(
        `Signed one-time Paper B activation issued for ${selectedCentreId} (${res.sms_notification_ref || "secure notice queued"}).`
      );
      await loadAll(true);
    } catch (e) {
      setError(e.message);
    } finally {
      setActionBusy(false);
    }
  };

  const handleActivatePaperB = async () => {
    if (!selectedCentreId) return;
    setActionBusy(true);
    setError("");
    setActionMessage("");
    try {
      const res = await client.activateCentrePaperB(selectedCentreId);
      setActionMessage(`Paper B verified and ${res.paper_b_status || "RELEASED"} at ${selectedCentreId}.`);
      await loadAll(true);
    } catch (e) {
      setError(e.message);
    } finally {
      setActionBusy(false);
    }
  };

  const handleIncidentUpdate = async () => {
    if (!pendingAction) return;
    try {
      await client.updateIncidentStatus(pendingAction.incidentId, pendingAction.newStatus, "Updated via Command Center");
      setPendingAction(null);
      await loadAll(true);
    } catch (e) {
      setError(e.message);
      setPendingAction(null);
    }
  };

  if (loading && !overview) return <LoadingState label="Loading Command Center live operations..." />;

  const ops = overview?.operations || {};
  const qa = ops.paper_a_quorum || { current: 0, required: 3, quorum_met: false };
  const qb = ops.paper_b_quorum || { current: 0, required: 3, quorum_met: false };
  const audit = overview?.audit_verification || {};
  const incSummary = overview?.incident_summary || {};
  const incidents = overview?.incidents || [];
  const events = overview?.events || [];
  const lifecycle = overview?.lifecycle_timeline || [];

  const liveStreamItems = liveFeed.map((ev) => ({
    id: ev.event_id || `live-${ev.seq_id}`,
    title: `[#${ev.seq_id}] ${ev.module} :: ${ev.event_type}`,
    badge: ev.centre_id || (ev.paper_variant ? `PAPER ${ev.paper_variant}` : "SYSTEM"),
    tone: ev.event_type?.includes("incident") ? "crit" : "ok",
    timestamp: ev.created_at || "",
    detail: ev.summary || "",
  }));

  const lifecycleItems = lifecycle.map((m, idx) => ({
    id: m.id || `stage-${idx}`,
    title: m.event_name,
    badge: m.status,
    tone: toneForStatus(m.status),
    timestamp: m.timestamp || "PENDING",
    detail: [
      m.exam_id ? `Exam: ${m.exam_id}` : null,
      m.paper_variant ? `Variant: ${m.paper_variant}` : null,
      m.centre_id ? `Centre: ${m.centre_id}` : null,
      m.detail || null,
    ]
      .filter(Boolean)
      .join(" · "),
  }));

  const timelineItems = events.slice(0, 12).map((ev) => ({
    id: ev.event_id,
    title: `${ev.source_module} :: ${ev.action}`,
    badge: `${ev.severity} / ${ev.result}`,
    tone: ev.severity === "CRITICAL" || ev.severity === "HIGH" ? "crit" : ev.result === "ALLOW" ? "ok" : "warn",
    timestamp: ev.timestamp,
    detail: `actor=${ev.actor_id || "system"} category=${ev.category}`,
  }));

  const centreColumns = [
    {
      key: "centre_id",
      label: "Centre ID",
      render: (r) => (
        <button
          className="btn"
          style={{ padding: "3px 8px", fontSize: 11.5, fontFamily: "var(--font-mono, monospace)" }}
          onClick={() => handleSelectCentre(r.centre_id)}
        >
          {r.centre_id}
        </button>
      ),
    },
    {
      key: "connection_status",
      label: "Connection",
      render: (r) => (
        <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
          <StatusBadge tone={toneForStatus(r.connection_status)}>{r.connection_status}</StatusBadge>
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{r.mode}</span>
        </div>
      ),
    },
    {
      key: "paper_a_status",
      label: "Paper A",
      render: (r) => <StatusBadge tone={toneForStatus(r.paper_a_status)}>{r.paper_a_status}</StatusBadge>,
    },
    {
      key: "paper_b_status",
      label: "Paper B",
      render: (r) => <StatusBadge tone={toneForStatus(r.paper_b_status)}>{r.paper_b_status}</StatusBadge>,
    },
    {
      key: "integrity_verified",
      label: "Integrity",
      render: (r) => (
        <StatusBadge tone={r.integrity_verified ? "ok" : "warn"}>
          {r.integrity_verified ? "VERIFIED" : "PENDING"}
        </StatusBadge>
      ),
    },
    {
      key: "exam_status",
      label: "Exam Status",
      render: (r) => <span className="mono" style={{ fontSize: 11.5 }}>{r.exam_status}</span>,
    },
    {
      key: "students",
      label: "Students",
      render: (r) => (
        <span className="mono" style={{ fontSize: 11.5 }}>
          {r.student_active || 0} active / {r.student_completed || 0} done
        </span>
      ),
    },
    {
      key: "active_incident",
      label: "Incident",
      render: (r) =>
        r.active_incident ? (
          <StatusBadge tone="crit">{r.active_incident}</StatusBadge>
        ) : (
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>NONE REPORTED</span>
        ),
    },
    {
      key: "inspect",
      label: "Action",
      render: (r) => (
        <button className="btn" style={{ padding: "4px 10px", fontSize: 11.5 }} onClick={() => handleSelectCentre(r.centre_id)}>
          Timeline
        </button>
      ),
    },
  ];

  const incidentColumns = [
    { key: "incident_id", label: "Incident ID", render: (r) => <span className="mono">{r.incident_id}</span> },
    {
      key: "severity",
      label: "Severity",
      render: (r) => (
        <StatusBadge tone={r.severity === "CRITICAL" || r.severity === "HIGH" ? "crit" : "warn"}>{r.severity}</StatusBadge>
      ),
    },
    { key: "title", label: "Rule / Detection" },
    { key: "status", label: "Status", render: (r) => <StatusBadge tone={r.status === "OPEN" ? "warn" : "ok"}>{r.status}</StatusBadge> },
    {
      key: "actions",
      label: "Action",
      render: (r) =>
        r.status === "OPEN" ? (
          <button
            className="btn"
            style={{ padding: "4px 10px", fontSize: 11.5 }}
            onClick={() => setPendingAction({ incidentId: r.incident_id, newStatus: "RESOLVED_FP" })}
          >
            Resolve FP
          </button>
        ) : (
          <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>CLOSED</span>
        ),
    },
  ];

  const emState = centreDetail?.emergency_state || {};
  const centreTimelineItems = (centreDetail?.events || []).map((ev, idx) => ({
    id: ev.event_id || `c-ev-${idx}`,
    title: ev.title || ev.action || "Centre Event",
    badge: ev.status || ev.result || "INFO",
    tone: toneForStatus(ev.status || ev.result),
    timestamp: ev.timestamp || "",
    detail: ev.detail || "",
  }));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="section-head" style={{ flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, letterSpacing: "-0.02em" }}>COMMAND CENTER</h1>
          <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
            Live Examination Operations &amp; Centre Monitoring
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <StatusBadge tone={toneForStatus(streamStatus)}>{streamStatus}</StatusBadge>
          <button className="btn" onClick={() => loadAll(false)}>Refresh</button>
        </div>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="grid-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))" }}>
        <StatCard
          title="QUESTION VAULT"
          value={ops.vault_status || "UNKNOWN"}
          sub={`${ops.vault_questions ?? 0} encrypted questions`}
          badgeText={ops.vault_status === "SECURED" ? "ENCRYPTED" : "AWAITING"}
          badgeTone={toneForStatus(ops.vault_status)}
        />
        <StatCard
          title="EXAMINATION CENTRES"
          value={ops.total_centres ?? 0}
          sub={`${ops.online_centres ?? 0} online · ${ops.verified_centres ?? 0} verified`}
          badgeText={`${ops.verified_centres ?? 0} VERIFIED`}
          badgeTone={ops.verified_centres > 0 ? "ok" : "info"}
        />
        <StatCard
          title="PAPER A / PAPER B"
          value={`${qa.current ?? 0}/3 · ${qb.current ?? 0}/3`}
          sub={`A: ${ops.paper_a_status || "PENDING"} · B: ${ops.paper_b_status || "STANDBY"}`}
          badgeText={qa.quorum_met && qb.quorum_met ? "QUORUM VERIFIED" : "AWAITING QUORUM"}
          badgeTone={qa.quorum_met && qb.quorum_met ? "ok" : "warn"}
        />
        <StatCard
          title="SESSIONS & INCIDENTS"
          value={`${ops.active_student_sessions ?? 0} / ${ops.active_incidents ?? incSummary.open ?? 0}`}
          sub={`${ops.completed_student_sessions ?? 0} completed · Audit: ${audit.valid ? "VERIFIED" : "CHECK"}`}
          badgeText={(ops.active_incidents ?? 0) > 0 ? "ATTENTION" : "CLEAR"}
          badgeTone={(ops.active_incidents ?? 0) > 0 ? "crit" : "ok"}
        />
      </div>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">LIVE EXAMINATION LIFECYCLE TIMELINE</span>
          <StatusBadge tone="info">{lifecycleItems.length} STAGES</StatusBadge>
        </div>
        <EventTimeline items={lifecycleItems} />
      </div>

      <div className="panel">
        <div className="panel-header" style={{ flexWrap: "wrap", gap: 10 }}>
          <span className="panel-title">CENTRE-LEVEL MONITORING ({centresData.total ?? 0})</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setOffset(0);
                setSearch(e.target.value);
              }}
              placeholder="Search centre ID or name..."
              style={{
                background: "var(--bg-secondary)",
                color: "var(--text-primary)",
                border: "1px solid var(--border-subtle)",
                borderRadius: 6,
                padding: "6px 10px",
                fontSize: 12.5,
                minWidth: 200,
              }}
            />
            {["all", "online", "offline", "incident", "paper_b"].map((mode) => (
              <button
                key={mode}
                className={filterMode === mode ? "btn btn-primary" : "btn"}
                style={{ padding: "5px 10px", fontSize: 11.5, textTransform: "uppercase" }}
                onClick={() => {
                  setOffset(0);
                  setFilterMode(mode);
                }}
              >
                {mode.replace("_", " ")}
              </button>
            ))}
          </div>
        </div>

        <DataTable
          columns={centreColumns}
          rows={centresData.centres || []}
          emptyText="No examination centres match the current filter. Dispatch papers from BLACK BOX to populate centre telemetry."
        />

        {(centresData.total || 0) > limit && (
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12 }}>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              Showing {offset + 1}–{Math.min(offset + limit, centresData.total)} of {centresData.total}
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>
                Prev
              </button>
              <button
                className="btn"
                disabled={offset + limit >= centresData.total}
                onClick={() => setOffset(offset + limit)}
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {selectedCentreId && (
        <div className="panel" style={{ borderColor: emState.paper_a_status === "FAILED" ? "var(--accent-red, #EF4444)" : undefined }}>
          <div className="panel-header" style={{ flexWrap: "wrap", gap: 10 }}>
            <div>
              <span className="panel-title">CENTRE OPERATIONAL TIMELINE — {selectedCentreId}</span>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                Emergency Paper B Replacement Workflow & Per-Centre Audit Events (no keys or plaintext exposed)
              </div>
            </div>
            <button className="btn" onClick={() => setSelectedCentreId(null)}>Close</button>
          </div>

          {actionMessage && (
            <div
              className="mono"
              style={{
                padding: "10px 12px",
                marginBottom: 12,
                borderRadius: 12,
                background: "var(--bg-secondary)",
                border: "1px solid var(--border-subtle)",
                fontSize: 12,
              }}
            >
              {actionMessage}
            </div>
          )}

          {centreDetailLoading && !centreDetail ? (
            <LoadingState label={`Loading ${selectedCentreId} timeline...`} />
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div className="grid-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))" }}>
                <StatCard
                  title="PAPER A AT CENTRE"
                  value={emState.paper_a_status || centreDetail?.record?.paper_a_status || "PENDING"}
                  badgeTone={toneForStatus(emState.paper_a_status || "READY")}
                  badgeText={emState.paper_a_status === "FAILED" ? "BLOCKED" : "PRIMARY"}
                />
                <StatCard
                  title="PAPER B AT CENTRE"
                  value={emState.paper_b_status || "STANDBY"}
                  sub={emState.replacement_request_id ? `Req: ${emState.replacement_request_id}` : "Pre-dispatched backup"}
                  badgeTone={toneForStatus(emState.paper_b_status || "STANDBY")}
                  badgeText="BACKUP"
                />
                <StatCard
                  title="ACTIVE VARIANT"
                  value={emState.active_variant || "PAPER_A"}
                  sub={emState.sms_notification_ref ? `Ref: ${emState.sms_notification_ref}` : "Single-variant lock"}
                  badgeTone="info"
                  badgeText="LOCKED"
                />
                <StatCard
                  title="CENTRE SESSIONS"
                  value={(centreDetail?.student_sessions || []).length}
                  sub="Recorded student sessions"
                  badgeTone="info"
                  badgeText={centreDetail?.record?.mode || "ONLINE"}
                />
              </div>

              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                  padding: 12,
                  borderRadius: 6,
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-secondary)",
                }}
              >
                <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                  EMERGENCY PAPER B REPLACEMENT CONTROLS ({selectedCentreId})
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                  <input
                    type="text"
                    value={incidentReason}
                    onChange={(e) => setIncidentReason(e.target.value)}
                    placeholder="Verified incident reason..."
                    style={{
                      flex: "1 1 260px",
                      background: "var(--bg-secondary, #111113)",
                      color: "var(--text-primary, #F4F4F5)",
                      border: "1px solid var(--border-subtle, #27272A)",
                      borderRadius: 6,
                      padding: "7px 10px",
                      fontSize: 12.5,
                    }}
                  />
                  <button
                    className="btn btn-danger"
                    disabled={actionBusy || emState.paper_a_status === "FAILED"}
                    onClick={handleReportIncident}
                  >
                    1. Report Paper A Incident
                  </button>
                  <button
                    className="btn"
                    disabled={actionBusy || emState.paper_a_status !== "FAILED" || emState.paper_b_status === "AUTHORISED" || emState.paper_b_status === "RELEASED"}
                    onClick={handleAuthorisePaperB}
                  >
                    2. Authorise Paper B Replacement
                  </button>
                  <button
                    className="btn btn-primary"
                    disabled={actionBusy || emState.paper_b_status !== "AUTHORISED"}
                    onClick={handleActivatePaperB}
                  >
                    3. Activate & Release Paper B
                  </button>
                </div>
              </div>

              <div>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 8 }}>
                  CENTRE AUDIT & OPERATIONAL EVENTS
                </div>
                <EventTimeline items={centreTimelineItems} />
              </div>
            </div>
          )}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(pendingAction)}
        title="Confirm Incident Resolution"
        message={`Mark incident ${pendingAction?.incidentId} as false positive? Audit trail remains immutable.`}
        onConfirm={handleIncidentUpdate}
        onCancel={() => setPendingAction(null)}
      />
    </div>
  );
}
