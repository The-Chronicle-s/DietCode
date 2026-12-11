import React, { useCallback, useEffect, useState } from "react";
import { DataTable, ErrorBanner, LoadingState, StatCard, StatusBadge } from "../components/UI.jsx";

function toneForLevel(lvl) {
  const s = String(lvl || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "crit";
  if (s === "ELEVATED" || s === "MEDIUM" || s === "ANOMALY") return "warn";
  return "ok";
}

export function AiMonitorScreen({ client }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [selectedFinding, setSelectedFinding] = useState(null);

  const loadStatus = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setError("");
      try {
        const res = await client.aiMonitorStatus();
        setData(res);
      } catch (err) {
        setError(err.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [client]
  );

  useEffect(() => {
    loadStatus(false);
    const timer = setInterval(() => loadStatus(true), 4000);
    return () => clearInterval(timer);
  }, [loadStatus]);

  useEffect(() => {
    if (typeof client.subscribeCommandStream !== "function") return undefined;
    return client.subscribeCommandStream({
      getLastSeqId: () => 0,
      onStatus: () => {},
      onEvent: (evName) => {
        if (evName === "live_update" || evName === "connected") {
          loadStatus(true);
        }
      },
    });
  }, [client, loadStatus]);

  if (loading && !data) return <LoadingState label="Initializing AI Continuous Process Monitor..." />;

  const processes = data?.processes || [];
  const findings = data?.findings || [];
  const columns = [
    {
      key: "severity",
      label: "Severity",
      render: (r) => <StatusBadge tone={toneForLevel(r.severity)}>{r.severity}</StatusBadge>,
    },
    {
      key: "centre_id",
      label: "Scope",
      render: (r) => <span className="mono" style={{ fontWeight: 600 }}>{r.centre_id}</span>,
    },
    {
      key: "process",
      label: "Process",
      render: (r) => <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{r.process}</span>,
    },
    {
      key: "title",
      label: "Detected Anomaly",
      render: (r) => <span className="mono" style={{ fontSize: 12 }}>{r.title}</span>,
    },
    {
      key: "assessment",
      label: "AI Assessment",
      render: (r) => <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{r.assessment}</span>,
    },
    {
      key: "inspect",
      label: "Action",
      render: (r) => (
        <button className="btn" style={{ padding: "4px 10px", fontSize: 11.5 }} onClick={() => setSelectedFinding(r)}>
          Inspect
        </button>
      ),
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div className="section-head" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 700, letterSpacing: "-0.01em" }}>AI MONITOR</h1>
          <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
            Continuous Process Surveillance &amp; Anomaly Detection
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <StatusBadge tone="ok">CONTINUOUS SCAN · 4S</StatusBadge>
          <button
            className="btn btn-primary"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              await loadStatus(true);
              setBusy(false);
            }}
          >
            {busy ? "Scanning..." : "Scan Now"}
          </button>
        </div>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="grid-4">
        <StatCard
          title="AI RISK SCORE"
          value={`${data?.risk_score ?? 0}/100`}
          sub={`Last scan: ${String(data?.scanned_at || "").slice(11, 19)} UTC`}
          badgeText={data?.threat_level || "NOMINAL"}
          badgeTone={toneForLevel(data?.threat_level)}
        />
        <StatCard
          title="WATCHED PROCESSES"
          value={processes.length}
          sub="Active pipeline monitors"
          badgeText="ONLINE"
          badgeTone="ok"
        />
        <StatCard
          title="ANOMALIES FOUND"
          value={data?.anomalies_count ?? 0}
          sub={`${data?.critical_count ?? 0} critical findings`}
          badgeText={(data?.anomalies_count ?? 0) > 0 ? "DETECTED" : "CLEAR"}
          badgeTone={(data?.anomalies_count ?? 0) > 0 ? "crit" : "ok"}
        />
        <StatCard
          title="AI VERDICT"
          value={data?.threat_level === "NOMINAL" ? "SECURE" : "MALICIOUS / ANOMALY"}
          sub={data?.threat_level === "NOMINAL" ? "No active threats" : "Review findings below"}
          badgeText={data?.threat_level || "NOMINAL"}
          badgeTone={toneForLevel(data?.threat_level)}
        />
      </div>

      {/* LIVE WATCHED PROCESSES */}
      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">CONTINUOUSLY MONITORED PROCESSES</span>
          <StatusBadge tone="info">{processes.length} MONITORS</StatusBadge>
        </div>
        <div className="grid-3" style={{ gap: 10 }}>
          {processes.map((proc) => (
            <div
              key={proc.name}
              style={{
                padding: 12,
                background: "var(--bg-secondary)",
                border: `1px solid ${proc.status === "CRITICAL" ? "rgba(220, 38, 38, 0.3)" : proc.status === "ANOMALY" ? "rgba(217, 119, 6, 0.3)" : "var(--border-subtle)"}`,
                borderRadius: 14,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 6 }}>
                <strong style={{ fontSize: 12.5 }}>{proc.name}</strong>
                <StatusBadge tone={toneForLevel(proc.status)}>{proc.status}</StatusBadge>
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                {proc.detail}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* DETECTED ANOMALIES & MALICIOUS ACTIVITY */}
      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">DETECTED ANOMALIES &amp; MALICIOUS ACTIVITY ({findings.length})</span>
          <StatusBadge tone={findings.length > 0 ? "crit" : "ok"}>
            {findings.length > 0 ? "ACTION REQUIRED" : "ALL CLEAR"}
          </StatusBadge>
        </div>
        <DataTable columns={columns} rows={findings} emptyText="No anomalies or malicious processes detected." />
      </div>

      {selectedFinding && (
        <div className="drawer-backdrop" onClick={() => setSelectedFinding(null)}>
          <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
              <strong className="mono" style={{ fontSize: 13 }}>AI FINDING · {selectedFinding.title}</strong>
              <button className="btn" onClick={() => setSelectedFinding(null)}>Close</button>
            </div>
            <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
              <StatusBadge tone={toneForLevel(selectedFinding.severity)}>{selectedFinding.severity}</StatusBadge>
              <StatusBadge tone="info">{selectedFinding.centre_id}</StatusBadge>
            </div>
            <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 12 }}>
              <div><strong>Process:</strong> {selectedFinding.process}</div>
              <div><strong>Detected At:</strong> {selectedFinding.timestamp}</div>
            </div>
            <div className="panel" style={{ background: "var(--bg-secondary)", marginBottom: 12 }}>
              <div className="panel-title" style={{ marginBottom: 6 }}>AI Assessment</div>
              <div style={{ fontSize: 13, color: "var(--text-primary)" }}>{selectedFinding.assessment}</div>
            </div>
            <div className="panel" style={{ background: "var(--bg-secondary)" }}>
              <div className="panel-title" style={{ marginBottom: 6 }}>Recommended Action</div>
              <div style={{ fontSize: 13, color: "var(--text-primary)" }}>{selectedFinding.recommendation}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
