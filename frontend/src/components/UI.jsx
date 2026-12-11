import React from "react";

export function BlackBoxLogo({ size = 28 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="BLACK BOX Logo"
      style={{ flexShrink: 0 }}
    >
      <rect width="32" height="32" rx="8" fill="#1D1D1F" />
      <path
        d="M16 6.5L24.5 11.2V20.8L16 25.5L7.5 20.8V11.2L16 6.5Z"
        stroke="#FFFFFF"
        strokeWidth="1.7"
        strokeLinejoin="round"
      />
      <path d="M7.5 11.2L16 16L24.5 11.2" stroke="#FFFFFF" strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M16 16V25.5" stroke="#7C3AED" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="16" cy="16" r="2.2" fill="#7C3AED" />
    </svg>
  );
}

export function StatusBadge({ tone = "info", children }) {
  const cls =
    tone === "ok"
      ? "badge badge-ok"
      : tone === "crit"
      ? "badge badge-crit"
      : tone === "warn"
      ? "badge badge-warn"
      : "badge badge-info";
  return <span className={cls}>{children}</span>;
}

export function StatCard({ title, value, sub, badgeTone, badgeText }) {
  return (
    <div className="panel">
      <div className="panel-header">
        <span className="panel-title">{title}</span>
        {badgeText && <StatusBadge tone={badgeTone}>{badgeText}</StatusBadge>}
      </div>
      <div className="stat-value">{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export function DataTable({ columns, rows, emptyText = "No records available." }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key}>{c.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} style={{ color: "var(--text-muted)", textAlign: "center", padding: "18px" }}>
                {emptyText}
              </td>
            </tr>
          ) : (
            rows.map((r, idx) => (
              <tr key={r.id || r.paper_id || r.event_id || r.incident_id || idx}>
                {columns.map((c) => (
                  <td key={c.key}>{c.render ? c.render(r) : r[c.key]}</td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

export function EventTimeline({ items }) {
  if (!items || items.length === 0) {
    return <div style={{ color: "var(--text-muted)", fontSize: 12.5 }}>No timeline events recorded yet.</div>;
  }
  return (
    <div className="timeline">
      {items.map((item, idx) => (
        <div className="timeline-item" key={item.id || item.event_id || idx}>
          <div className="timeline-dot" />
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>{item.title}</span>
            {item.badge && <StatusBadge tone={item.tone || "info"}>{item.badge}</StatusBadge>}
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{item.timestamp}</span>
          </div>
          {item.detail && <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>{item.detail}</div>}
        </div>
      ))}
    </div>
  );
}

export function BarChart({ data }) {
  const maxVal = Math.max(1, ...data.map((d) => d.value));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      {data.map((d) => (
        <div key={d.label} style={{ display: "grid", gridTemplateColumns: "110px 1fr 48px", alignItems: "center", gap: 10 }}>
          <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>{d.label}</span>
          <div style={{ height: 8, background: "var(--bg-secondary)", borderRadius: 2, overflow: "hidden", border: "1px solid var(--border-subtle)" }}>
            <div
              style={{
                width: `${Math.round((d.value / maxVal) * 100)}%`,
                height: "100%",
                background: d.color || "var(--text-primary)",
                transition: "width 0.2s ease",
              }}
            />
          </div>
          <span className="mono" style={{ fontSize: 12, textAlign: "right" }}>{d.value}</span>
        </div>
      ))}
    </div>
  );
}

export function ConfirmDialog({ open, title, message, onConfirm, onCancel, danger = false }) {
  if (!open) return null;
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h3 style={{ margin: "0 0 8px", fontSize: 15 }}>{title}</h3>
        <p style={{ margin: "0 0 18px", color: "var(--text-secondary)", fontSize: 13 }}>{message}</p>
        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
          <button className="btn" onClick={onCancel}>Cancel</button>
          <button className={danger ? "btn btn-danger" : "btn btn-primary"} onClick={onConfirm}>Confirm</button>
        </div>
      </div>
    </div>
  );
}

export function LoadingState({ label = "Loading backend telemetry..." }) {
  return <div className="panel mono" style={{ color: "var(--text-secondary)", fontSize: 12.5 }}>{label}</div>;
}

export function ErrorBanner({ message, onDismiss }) {
  if (!message) return null;
  return (
    <div className="error-bar" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
      <span>{message}</span>
      {onDismiss && <button className="btn" style={{ padding: "2px 8px" }} onClick={onDismiss}>Dismiss</button>}
    </div>
  );
}
