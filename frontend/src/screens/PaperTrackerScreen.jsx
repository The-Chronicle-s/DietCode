import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  DataTable,
  ErrorBanner,
  LoadingState,
  StatCard,
  StatusBadge,
} from "../components/UI.jsx";

function toneForSeverity(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "crit";
  if (s === "MEDIUM") return "warn";
  if (s === "INFO" || s === "LOW") return "ok";
  return "info";
}

function sinceIsoForWindow(win) {
  const now = Date.now();
  if (win === "15M") return new Date(now - 15 * 60 * 1000).toISOString();
  if (win === "1H") return new Date(now - 60 * 60 * 1000).toISOString();
  if (win === "24H") return new Date(now - 24 * 60 * 60 * 1000).toISOString();
  return "";
}

export function PaperTrackerScreen({ client }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [streamStatus, setStreamStatus] = useState("RECONNECTING");

  const [centreFilter, setCentreFilter] = useState("");
  const [variantFilter, setVariantFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [timeWindow, setTimeWindow] = useState("ALL");

  const [selectedAlert, setSelectedAlert] = useState(null);
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const lastSeqRef = useRef(0);

  const loadOverview = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setError("");
      try {
        const res = await client.paperTrackerOverview({
          centreId: centreFilter,
          paperVariant: variantFilter,
          severity: severityFilter,
          since: sinceIsoForWindow(timeWindow),
          limit: 200,
        });
        setData(res);
      } catch (e) {
        setError(e.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [client, centreFilter, variantFilter, severityFilter, timeWindow]
  );

  useEffect(() => {
    loadOverview(false);
    const poll = setInterval(() => loadOverview(true), 5000);
    return () => clearInterval(poll);
  }, [loadOverview]);

  useEffect(() => {
    if (typeof client.subscribeCommandStream !== "function") return undefined;
    return client.subscribeCommandStream({
      getLastSeqId: () => lastSeqRef.current,
      onStatus: (st) => setStreamStatus(st),
      onEvent: (evName, payload) => {
        if (evName === "connected") {
          setStreamStatus("LIVE");
          if (typeof payload?.latest_seq_id === "number") {
            lastSeqRef.current = payload.latest_seq_id;
          }
          loadOverview(true);
          return;
        }
        if (evName === "live_update") {
          if (typeof payload?.seq_id === "number" && payload.seq_id > lastSeqRef.current) {
            lastSeqRef.current = payload.seq_id;
          }
          if (
            [
              "paper_tracker_alert",
              "paper_tracker_investigated",
              "workflow_dispatched",
              "centre_unlocked",
              "emergency_changed",
              "kill_switch",
              "lockdown_cleared",
            ].includes(payload?.event_type)
          ) {
            loadOverview(true);
          }
        }
      },
    });
  }, [client, loadOverview]);

  const handleInvestigate = async (status, restoreDevice = false) => {
    if (!selectedAlert) return;
    setBusy(true);
    setError("");
    try {
      const updated = await client.investigatePaperTrackerAlert(
        selectedAlert.alert_id,
        status,
        notes || `Updated to ${status}`,
        restoreDevice
      );
      setSelectedAlert(updated);
      setNotes("");
      await loadOverview(true);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <LoadingState label="Loading PAPER TRACKER monitoring..." />;

  const alerts = data?.alerts || [];
  const columns = [
    {
      key: "received_at",
      label: "Time (UTC)",
      render: (r) => <span className="mono" style={{ fontSize: 11.5 }}>{String(r.received_at || "").slice(0, 19).replace("T", " ")}</span>,
    },
    {
      key: "centre_id",
      label: "Centre",
      render: (r) => <span className="mono" style={{ fontWeight: 600 }}>{r.centre_id}</span>,
    },
    {
      key: "paper_variant",
      label: "Paper",
      render: (r) => (
        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          <StatusBadge tone="info">{r.paper_variant === "NONE" ? "SYSTEM" : `PAPER ${r.paper_variant}`}</StatusBadge>
          {r.paper_id && <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>{r.paper_id}</span>}
        </div>
      ),
    },
    {
      key: "device_id",
      label: "Device",
      render: (r) => <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>{r.device_id || "GATEWAY"}</span>,
    },
    {
      key: "event_type",
      label: "Event Type",
      render: (r) => <span className="mono" style={{ fontSize: 12 }}>{r.event_type}</span>,
    },
    {
      key: "severity",
      label: "Severity",
      render: (r) => <StatusBadge tone={toneForSeverity(r.severity)}>{r.severity}</StatusBadge>,
    },
    {
      key: "action_taken",
      label: "Action",
      render: (r) => (
        <StatusBadge tone={r.action_taken === "BLOCKED" || r.action_taken === "DEVICE_SUSPENDED" ? "crit" : "ok"}>
          {r.action_taken}
        </StatusBadge>
      ),
    },
    {
      key: "verification_status",
      label: "Verification",
      render: (r) => <StatusBadge tone={r.verification_status === "VERIFIED" ? "ok" : "warn"}>{r.verification_status}</StatusBadge>,
    },
    {
      key: "inspect",
      label: "Details",
      render: (r) => (
        <button className="btn" style={{ padding: "4px 10px", fontSize: 11.5 }} onClick={() => setSelectedAlert(r)}>
          Inspect
        </button>
      ),
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="section-head" style={{ flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, letterSpacing: "-0.02em" }}>PAPER TRACKER</h1>
          <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
            Real-Time Centre Access &amp; Integrity Alerts
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <StatusBadge tone={streamStatus === "LIVE" ? "ok" : streamStatus === "OFFLINE" ? "crit" : "warn"}>
            {streamStatus}
          </StatusBadge>
          <button className="btn" onClick={() => loadOverview(false)}>Refresh</button>
        </div>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="grid-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))" }}>
        <StatCard
          title="MONITORING"
          value={data?.monitoring_status || "UNKNOWN"}
          sub={`${data?.registered_agents ?? 0} centre agents`}
          badgeText={streamStatus}
          badgeTone={streamStatus === "LIVE" ? "ok" : "warn"}
        />
        <StatCard
          title="SECURITY ALERTS"
          value={data?.total_alerts ?? 0}
          sub={`${data?.critical_alerts ?? 0} critical · ${data?.total_events_recorded ?? 0} events`}
          badgeText={(data?.critical_alerts ?? 0) > 0 ? "CRITICAL" : "NOMINAL"}
          badgeTone={(data?.critical_alerts ?? 0) > 0 ? "crit" : "ok"}
        />
        <StatCard
          title="SUSPICIOUS CENTRES"
          value={data?.centres_with_suspicious_activity ?? 0}
          sub={(data?.suspicious_centre_ids || []).slice(0, 3).join(", ") || "None reported"}
          badgeText={(data?.centres_with_suspicious_activity ?? 0) > 0 ? "ACTIVE" : "CLEAR"}
          badgeTone={(data?.centres_with_suspicious_activity ?? 0) > 0 ? "warn" : "info"}
        />
      </div>

      <div className="panel">
        <div className="panel-header" style={{ flexWrap: "wrap", gap: 10 }}>
          <span className="panel-title">SECURITY EVENTS ({alerts.length})</span>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <input
              type="text"
              value={centreFilter}
              onChange={(e) => setCentreFilter(e.target.value)}
              placeholder="Filter Centre ID..."
              style={{
                background: "var(--bg-secondary)",
                color: "var(--text-primary)",
                border: "1px solid var(--border-subtle)",
                borderRadius: 6,
                padding: "6px 10px",
                fontSize: 12.5,
                minWidth: 140,
              }}
            />
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              style={{
                background: "var(--bg-secondary)",
                color: "var(--text-primary)",
                border: "1px solid var(--border-subtle)",
                borderRadius: 6,
                padding: "6px 10px",
                fontSize: 12.5,
              }}
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          </div>
        </div>

        <DataTable
          columns={columns}
          rows={alerts}
          emptyText="No Paper Tracker security events match the current filters."
        />
      </div>

      {selectedAlert && (
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">ALERT DETAILS — {selectedAlert.alert_id}</span>
            <button className="btn" onClick={() => setSelectedAlert(null)}>Close</button>
          </div>
          <div className="grid-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", marginBottom: 14 }}>
            <StatCard title="CENTRE / DEVICE" value={selectedAlert.centre_id} sub={`Device: ${selectedAlert.device_id || "UNKNOWN"}`} />
            <StatCard title="PAPER / EXAM" value={`PAPER ${selectedAlert.paper_variant}`} sub={selectedAlert.exam_id || "N/A"} />
            <StatCard
              title="SEVERITY / ACTION"
              value={selectedAlert.severity}
              sub={`Action: ${selectedAlert.action_taken}`}
              badgeTone={toneForSeverity(selectedAlert.severity)}
              badgeText={selectedAlert.verification_status}
            />
            <StatCard
              title="INVESTIGATION"
              value={selectedAlert.investigation_status}
              sub={selectedAlert.investigated_by ? `By: ${selectedAlert.investigated_by}` : "Pending review"}
            />
          </div>
          <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 12 }}>
            <div>Occurred (Origin UTC): {selectedAlert.occurred_at}</div>
            <div>Received (Backend UTC): {selectedAlert.received_at}</div>
            <div>Evidence (Sanitised): {JSON.stringify(selectedAlert.evidence || {})}</div>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Investigation notes..."
              style={{
                flex: "1 1 240px",
                background: "var(--bg-secondary)",
                color: "var(--text-primary)",
                border: "1px solid var(--border-subtle)",
                borderRadius: 6,
                padding: "7px 10px",
                fontSize: 12.5,
              }}
            />
            <button className="btn" disabled={busy} onClick={() => handleInvestigate("INVESTIGATING", false)}>
              Mark Investigating
            </button>
            <button className="btn btn-primary" disabled={busy} onClick={() => handleInvestigate("RESOLVED", false)}>
              Resolve Alert
            </button>
            <button className="btn" disabled={busy} onClick={() => handleInvestigate("RESOLVED", true)}>
              Resolve & Restore Device
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
