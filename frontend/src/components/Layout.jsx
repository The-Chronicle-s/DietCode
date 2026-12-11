import React from "react";
import {
  Activity,
  Bot,
  Clock,
  FileLock2,
  LayoutDashboard,
  Lock,
  LogOut,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { BlackBoxLogo, StatusBadge } from "./UI";

function NavIcon({ id }) {
  if (id === "command") return <LayoutDashboard size={15} strokeWidth={1.8} />;
  if (id === "vault") return <FileLock2 size={15} strokeWidth={1.8} />;
  if (id === "trustees") return <ShieldCheck size={15} strokeWidth={1.8} />;
  if (id === "paper_tracker") return <Activity size={15} strokeWidth={1.8} />;
  if (id === "security_inspector") return <Lock size={15} strokeWidth={1.8} />;
  if (id === "ai_monitor") return <Bot size={15} strokeWidth={1.8} />;
  return <Clock size={15} strokeWidth={1.8} />;
}

export const PORTALS = [
  { id: "central", path: "/central", label: "Central Authority" },
  { id: "centre", path: "/centre", label: "Centre Server" },
  { id: "student", path: "/student", label: "Student CBT" },
];

export const SCREENS = [
  { id: "command", label: "COMMAND CENTER", roles: ["admin", "auditor"] },
  { id: "paper_tracker", label: "PAPER TRACKER", roles: ["admin", "auditor"] },
  { id: "vault", label: "BLACK BOX", roles: ["admin", "setter", "auditor"] },
  { id: "trustees", label: "TRUSTEE APPROVAL", roles: ["admin", "trustee", "auditor"] },
  { id: "security_inspector", label: "SECURITY INSPECTOR", roles: ["admin", "auditor"] },
  { id: "ai_monitor", label: "AI MONITOR", roles: ["admin", "auditor"] },
];

export function Layout({
  user,
  health,
  activePortal,
  onSelectPortal,
  activeScreen,
  onNavigate,
  onOpenRedTeam,
  onOpenAudit,
  onLogout,
  children,
}) {
  const visibleScreens = SCREENS.filter((s) => !user || s.roles.includes(user.role));

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <BlackBoxLogo size={28} />
          <div>
            <div className="brand-title">BLACK BOX</div>
            <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>Enterprise Security</div>
          </div>
        </div>

        <div style={{ marginBottom: 14 }}>
          <div style={{ fontSize: 10.5, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em", padding: "0 8px 6px" }}>
            Portals
          </div>
          {PORTALS.map((pt) => (
            <button
              key={pt.id}
              className={`nav-item ${activePortal === pt.id ? "active" : ""}`}
              onClick={() => onSelectPortal(pt.id)}
            >
              <span>{pt.label}</span>
            </button>
          ))}
        </div>

        {activePortal === "central" && (
          <nav style={{ flex: 1 }}>
            <div style={{ fontSize: 10.5, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em", padding: "0 8px 6px" }}>
              Central Modules
            </div>
            {visibleScreens.map((s) => (
              <button
                key={s.id}
                className={`nav-item ${activeScreen === s.id ? "active" : ""}`}
                onClick={() => onNavigate(s.id)}
              >
                <NavIcon id={s.id} />
                <span>{s.label}</span>
              </button>
            ))}
          </nav>
        )}

        {activePortal !== "central" && <div style={{ flex: 1 }} />}

        <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 12, fontSize: 11.5, color: "var(--text-secondary)" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <span>API Bridge</span>
            <span className="mono" style={{ fontSize: 11, color: health?.status === "ok" ? "var(--text-primary)" : "var(--text-muted)" }}>
              {health?.status === "ok" ? "ONLINE" : "OFFLINE"}
            </span>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <span>Hardware</span>
            <StatusBadge tone="warn">SIMULATED</StatusBadge>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span>Edge / RLS</span>
            <StatusBadge tone="info">{health?.external_waf_active ? "ACTIVE" : "LOCAL BRIDGE"}</StatusBadge>
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-primary)" }}>
            {activePortal === "central"
              ? SCREENS.find((s) => s.id === activeScreen)?.label || "CENTRAL AUTHORITY"
              : PORTALS.find((p) => p.id === activePortal)?.label.toUpperCase()}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <button className="btn" style={{ display: "inline-flex", alignItems: "center", gap: 6 }} onClick={onOpenRedTeam}>
              <ShieldAlert size={14} /> Red-Team Simulator
            </button>
            <button className="btn" onClick={onOpenAudit}>Audit Chain</button>
            <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>{user.user_id}</span>
            <StatusBadge tone="info">{user.role}</StatusBadge>
            <StatusBadge tone={user.mfa_verified ? "ok" : "warn"}>
              {user.mfa_verified ? "MFA VERIFIED" : "NO MFA"}
            </StatusBadge>
            <button className="btn" style={{ display: "inline-flex", alignItems: "center", gap: 6 }} onClick={onLogout}>
              <LogOut size={14} /> Logout
            </button>
          </div>
        </header>
        <main className="content">{children}</main>
      </div>
    </div>
  );
}
