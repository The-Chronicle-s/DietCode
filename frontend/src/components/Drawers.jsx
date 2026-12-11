import React, { useEffect, useState } from "react";
import { ErrorBanner, StatusBadge } from "./UI";

const ATTACKS = [
  { id: "premature_unlock", label: "1. Premature Unlock (<3 Trustees)" },
  { id: "insider_paper_swap", label: "2. Insider Paper Swap (Merkle Tamper)" },
  { id: "offline_token_replay", label: "3. Offline Token Replay (Wrong Centre)" },
  { id: "corrupt_shamir_shard", label: "4. Corrupt Shamir Shard (#2)" },
];

export function RedTeamDrawer({ open, onClose, client }) {
  const [results, setResults] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run(attackId) {
    setBusy(true);
    setError("");
    try {
      const res = await client.runRedTeam(attackId);
      setResults((prev) => [res, ...prev]);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!open) return null;
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header">
          <h2 className="panel-title">Red-Team Simulator (Live Backend)</h2>
          <button className="btn" onClick={onClose}>Close</button>
        </div>
        <ErrorBanner message={error} onDismiss={() => setError("")} />
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 16 }}>
          {ATTACKS.map((a) => (
            <button key={a.id} className="btn" disabled={busy} onClick={() => run(a.id)} style={{ textAlign: "left" }}>
              {a.label}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {results.map((r, i) => (
            <div key={`${r.audit_event_id}-${i}`} className="panel" style={{ padding: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                <strong style={{ fontSize: 12.5 }}>{r.attack_name}</strong>
                <StatusBadge tone="ok">{r.outcome}</StatusBadge>
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                Time: {r.timestamp} | Ref: {r.evidence_ref} | Audit: {r.audit_event_id}
              </div>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>{r.detail}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function AuditChainDrawer({ open, onClose, client }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  async function load() {
    setError("");
    try {
      const res = await client.auditChain();
      setData(res);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => {
    if (open) load();
  }, [open]);

  if (!open) return null;
  const ver = data?.verification;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer-panel" style={{ width: 560, maxWidth: "95vw" }} onClick={(e) => e.stopPropagation()}>
        <div className="panel-header">
          <h2 className="panel-title">Hash-Chained Audit Drawer (Module 9)</h2>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn" onClick={load}>Verify Chain</button>
            <button className="btn" onClick={onClose}>Close</button>
          </div>
        </div>
        <ErrorBanner message={error} onDismiss={() => setError("")} />
        {ver && (
          <div className="notice-bar mono" style={{ fontSize: 12 }}>
            Chain: {ver.chain_valid ? "VERIFIED" : "BROKEN"} | Checkpoints: {ver.checkpoints_valid ? "VERIFIED" : "INVALID"} | Events: {ver.total_events}
          </div>
        )}
        <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: "74vh", overflowY: "auto" }}>
          {(data?.events || []).slice().reverse().map((e) => (
            <div key={e.event_id} className="panel" style={{ padding: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>{e.action} ({e.result})</span>
                <StatusBadge tone="ok">ED25519 SIGNED</StatusBadge>
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 3 }}>
                ID: {e.event_id} | Actor: {e.actor_id || "system"} | Centre: {e.centre_id || "-"}
              </div>
              <div className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)", marginTop: 2, wordBreak: "break-all" }}>
                Prev: {e.prev_hash.slice(0, 16)}... | Curr: {e.record_hash.slice(0, 16)}...
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
