import React, { useEffect, useState } from "react";
import { BlackBoxLogo, ErrorBanner, StatusBadge } from "./UI";

function CopyField({ label, value, onCopy, copiedKey, fieldKey }) {
  const isMissing = !value;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
      <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)", minWidth: 56 }}>{label}</span>
      <input
        readOnly
        className="input mono"
        style={{ padding: "4px 8px", fontSize: 11.5, flex: 1, minWidth: 0 }}
        value={isMissing ? "NOT CONFIGURED" : value}
        aria-label={`${label} ${fieldKey}`}
      />
      <button
        type="button"
        className="btn"
        style={{ padding: "4px 8px", fontSize: 11 }}
        disabled={isMissing}
        onClick={() => onCopy(value, fieldKey)}
      >
        {copiedKey === fieldKey ? "COPIED" : "COPY"}
      </button>
    </div>
  );
}

export function LoginView({ onLogin, health, sessionNotice }) {
  const isDevBypass = Boolean(health?.dev_auto_login);
  const [username, setUsername] = useState(isDevBypass ? "admin" : "admin_1");
  const [password, setPassword] = useState(isDevBypass ? "admin123" : "");
  const [mfaCode, setMfaCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [demoData, setDemoData] = useState(null);
  const [demoDisabled, setDemoDisabled] = useState(false);
  const [copiedKey, setCopiedKey] = useState("");

  useEffect(() => {
    if (health?.dev_auto_login) {
      setUsername("admin");
      setPassword("admin123");
      setMfaCode("");
    }
  }, [health?.dev_auto_login]);

  useEffect(() => {
    if (health?.dev_auto_login) return undefined;
    let active = true;
    const fetchDemo = () => {
      fetch("/api/v1/auth/demo-credentials")
        .then(async (res) => {
          if (!res.ok) {
            if (active) setDemoDisabled(true);
            return null;
          }
          return res.json();
        })
        .then((data) => {
          if (active && data) setDemoData(data);
        })
        .catch(() => {
          if (active) setDemoDisabled(true);
        });
    };
    fetchDemo();
    const timer = setInterval(fetchDemo, 10000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  async function copyText(text, key) {
    try {
      await navigator.clipboard.writeText(String(text));
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? "" : prev)), 1500);
    } catch {
      setError("Clipboard copy failed in this browser context.");
    }
  }

  function handleCopyAll() {
    if (!demoData?.accounts) return;
    const lines = [
      demoData.warning || "LOCAL DEMO CREDENTIALS ONLY — NOT PRODUCTION CREDENTIALS",
      "",
      ...demoData.accounts.map((a) =>
        `${a.label} (${a.role}): username=${a.username || "NOT CONFIGURED"} | password=${a.password || "NOT CONFIGURED"}${a.totp_code ? ` | totp=${a.totp_code}` : ""}`
      ),
    ];
    if (demoData.student_demo) {
      lines.push(
        `Student CBT (/student): centre_id=${demoData.student_demo.centre_id} | seat_id=${demoData.student_demo.seat_id} | student_id=${demoData.student_demo.student_id}`
      );
    }
    copyText(lines.join("\n"), "ALL");
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      await onLogin(username, password, mfaCode);
    } catch (err) {
      setError(err.message || "Authentication failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 20, background: "var(--bg-canvas)" }}>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: !isDevBypass && demoData ? "minmax(320px, 400px) minmax(360px, 600px)" : "minmax(320px, 420px)",
          gap: 20,
          width: "100%",
          maxWidth: !isDevBypass && demoData ? 1040 : 420,
          alignItems: "start",
        }}
      >
        <div className="panel" style={{ padding: 28 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <BlackBoxLogo size={26} />
              <strong style={{ letterSpacing: "-0.02em", fontSize: 15 }}>BLACK BOX</strong>
            </div>
            <StatusBadge tone={health?.status === "ok" ? "ok" : "crit"}>
              {health?.status === "ok" ? "API READY" : "API UNREACHABLE"}
            </StatusBadge>
          </div>
          <p style={{ color: "var(--text-secondary)", fontSize: 12.5, marginTop: 0, marginBottom: 18 }}>
            Enterprise Examination Security Platform. Session tokens are held strictly in memory.
          </p>

          {sessionNotice && <div className="notice-bar">{sessionNotice}</div>}
          <ErrorBanner message={error} onDismiss={() => setError("")} />

          <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>Username</label>
              <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>Password</label>
              <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </div>
            {!isDevBypass && (
              <div>
                <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>
                  TOTP MFA Code (required for Admin &amp; Trustee)
                </label>
                <input className="input mono" placeholder="6-digit TOTP" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} />
              </div>
            )}
            <button className="btn btn-primary" type="submit" disabled={loading} style={{ marginTop: 6 }}>
              {loading ? "Authenticating..." : "Authenticate"}
            </button>
          </form>

          {isDevBypass && (
            <div className="mono" style={{ marginTop: 12, fontSize: 11, color: "var(--text-muted)" }}>
              Constant login: admin / admin123
            </div>
          )}

          {!isDevBypass && demoDisabled && (
            <div className="mono" style={{ marginTop: 14, fontSize: 11, color: "var(--text-muted)" }}>
              Demo credentials panel is disabled outside local dev mode (set GP_DEV_BYPASS_LOGIN=1 for local evaluation).
            </div>
          )}
        </div>

        {!isDevBypass && demoData && (
          <div className="panel" style={{ padding: 22 }}>
            <div className="panel-header" style={{ flexWrap: "wrap", gap: 8 }}>
              <div>
                <h2 className="panel-title">DEMO CREDENTIALS</h2>
                <div className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)", marginTop: 2 }}>
                  {demoData.warning || "LOCAL DEMO CREDENTIALS ONLY — NOT PRODUCTION CREDENTIALS"}
                </div>
              </div>
              <button type="button" className="btn btn-primary" onClick={handleCopyAll}>
                {copiedKey === "ALL" ? "COPIED ALL" : "COPY ALL"}
              </button>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 10, maxHeight: "72vh", overflowY: "auto" }}>
              {(demoData.accounts || []).map((acc, idx) => (
                <div
                  key={`${acc.role}-${idx}`}
                  style={{
                    padding: 10,
                    background: "var(--bg-secondary)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 8,
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <strong style={{ fontSize: 12.5 }}>{acc.label}</strong>
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <StatusBadge tone={acc.configured ? "info" : "crit"}>
                        {acc.configured ? acc.role : "NOT CONFIGURED"}
                      </StatusBadge>
                      {acc.configured && (
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "2px 8px", fontSize: 11 }}
                          onClick={() => {
                            setUsername(acc.username || "");
                            setPassword(acc.password || "");
                            setMfaCode(acc.totp_code || "");
                          }}
                        >
                          Use
                        </button>
                      )}
                    </div>
                  </div>
                  {!acc.configured && (
                    <div className="mono" style={{ fontSize: 11, color: "var(--red)" }}>
                      NOT CONFIGURED — Set user credentials in api/server.py or GP_*_PASSWORD environment variables.
                    </div>
                  )}
                  <CopyField label="User" value={acc.username} onCopy={copyText} copiedKey={copiedKey} fieldKey={`u-${idx}`} />
                  <CopyField label="Pass" value={acc.password} onCopy={copyText} copiedKey={copiedKey} fieldKey={`p-${idx}`} />
                  {acc.mfa_required && (
                    <CopyField label="TOTP" value={acc.totp_code} onCopy={copyText} copiedKey={copiedKey} fieldKey={`t-${idx}`} />
                  )}
                </div>
              ))}

              {demoData.student_demo && (
                <div style={{ padding: 10, background: "var(--bg-secondary)", border: "1px solid var(--border-subtle)", borderRadius: 8, display: "flex", flexDirection: "column", gap: 6 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong style={{ fontSize: 12.5 }}>{demoData.student_demo.label}</strong>
                    <StatusBadge tone="info">student</StatusBadge>
                  </div>
                  <CopyField label="Centre" value={demoData.student_demo.centre_id} onCopy={copyText} copiedKey={copiedKey} fieldKey="stu-c" />
                  <CopyField label="Seat" value={demoData.student_demo.seat_id} onCopy={copyText} copiedKey={copiedKey} fieldKey="stu-s" />
                  <CopyField label="Student" value={demoData.student_demo.student_id} onCopy={copyText} copiedKey={copiedKey} fieldKey="stu-id" />
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
