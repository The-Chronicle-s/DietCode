import React, { useState } from "react";
import { ErrorBanner, StatusBadge } from "../components/UI";

const STEPS = [
  {
    step: 1,
    title: "STEP 1: HQ Database Dump & Entropy Seed Injection",
    desc: "Fires a simulated SQL/NoSQL dump against question storage and attempts to inject a predictable selection seed.",
  },
  {
    step: 2,
    title: "STEP 2: Man-in-the-Middle Sniff, Replay & Time-Lock Bypass",
    desc: "Captures a transit packet, clones the rolling 15-second session token, and sends an early Paper A fetch request.",
  },
  {
    step: 3,
    title: "STEP 3: Center Server Hard-Drive Clone & Single-Key Brute Force",
    desc: "Simulates stealing center server storage overnight with only Key Share 1 and attempting offline decryption of Paper B.",
  },
  {
    step: 4,
    title: "STEP 4: Student Browser DevTools Scraper & Memory Dump",
    desc: "Simulates opening DevTools (F12), dumping browser RAM at Question 12, and copying question text to leak externally.",
  },
];

export function AttackArenaScreen({ client }) {
  const [mode, setMode] = useState("standard");
  const [busyStep, setBusyStep] = useState(0);
  const [runningAll, setRunningAll] = useState(false);
  const [stepResults, setStepResults] = useState({});
  const [attackerLogs, setAttackerLogs] = useState([]);
  const [hqLogs, setHqLogs] = useState([]);
  const [tracerResult, setTracerResult] = useState(null);
  const [error, setError] = useState("");

  async function runStep(stepNum, activeMode = mode) {
    setBusyStep(stepNum);
    setError("");
    try {
      const res = await client.securitySuiteAttackArena(stepNum, activeMode, "185.220.101.4");
      setStepResults((prev) => ({ ...prev, [stepNum]: res }));
      setAttackerLogs((prev) => [
        {
          id: `${Date.now()}-${stepNum}-atk`,
          step: stepNum,
          httpStatus: res.httpStatus,
          pills: res.pills || [],
          payload: res.attackerLoot,
        },
        ...prev,
      ]);
      setHqLogs((prev) => [
        {
          id: `${Date.now()}-${stepNum}-hq`,
          step: stepNum,
          alert: res.hqTelemetry?.alert,
          severity: res.hqTelemetry?.severity,
          telemetry: res.hqTelemetry,
        },
        ...prev,
      ]);
      if (stepNum === 4 && activeMode === "standard") {
        setTracerResult(null);
      }
      return res;
    } catch (err) {
      setError(err.message);
      return null;
    } finally {
      setBusyStep(0);
    }
  }

  async function handleRunAll() {
    setRunningAll(true);
    setError("");
    for (const s of STEPS) {
      await runStep(s.step, mode);
    }
    setRunningAll(false);
  }

  async function handleTraceLeak(leakedText) {
    if (!leakedText) return;
    setError("");
    try {
      const decoded = await client.securitySuiteDecodeWatermark(leakedText);
      setTracerResult(decoded);
      setHqLogs((prev) => [
        {
          id: `${Date.now()}-trace`,
          step: 4,
          alert: "HQ_CANARY_WATERMARK_DECODED",
          severity: "CRITICAL",
          telemetry: {
            student_id: decoded.student_id,
            seat_number: decoded.seat_number,
            ip_address: decoded.ip_address,
            detail: decoded.found
              ? `Leaker identified: ${decoded.student_id} · Seat ${decoded.seat_number} · IP ${decoded.ip_address}`
              : decoded.error,
          },
        },
        ...prev,
      ]);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* TOP CONTROL HEADER */}
      <div className="panel" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 14 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 700, letterSpacing: "-0.02em" }}>
            RED-TEAM ATTACK ARENA
          </h1>
          <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
            4-Step Multi-Layer Attack Simulation &amp; Counter-Trap Verification
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <select
            className="select mono"
            style={{ minWidth: 320 }}
            value={mode}
            disabled={runningAll || busyStep !== 0}
            onChange={(e) => setMode(e.target.value)}
            aria-label="Attack Simulation Mode"
          >
            <option value="standard">Mode 1: Standard Attack (Pre-Breach Defense Active)</option>
            <option value="chain_break">Mode 2: Force Chain Break (Simulate Perimeter Breach -&gt; Poisoned / Half-Data Trap)</option>
          </select>
          <button
            className="btn btn-primary"
            disabled={runningAll || busyStep !== 0}
            onClick={handleRunAll}
          >
            {runningAll ? "Executing 4 Attacks..." : "Execute All 4 Attacks Sequentially"}
          </button>
        </div>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {/* 4 INTERACTIVE ATTACK CARDS */}
      <div className="grid-2" style={{ gap: 14 }}>
        {STEPS.map((s) => {
          const res = stepResults[s.step];
          const leakedText = res?.attackerLoot?.leakedText;
          return (
            <div key={s.step} className="panel" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 12 }}>
              <div>
                <div className="panel-header" style={{ marginBottom: 8 }}>
                  <span className="panel-title" style={{ color: "var(--text-primary)" }}>{s.title}</span>
                  {res && (
                    <StatusBadge tone={res.blocked ? "ok" : "crit"}>
                      HTTP {res.httpStatus}
                    </StatusBadge>
                  )}
                </div>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginBottom: 10 }}>
                  {s.desc}
                </div>
                {res?.pills?.length > 0 && (
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
                    {res.pills.map((pill) => (
                      <StatusBadge key={pill} tone={res.blocked ? "info" : "crit"}>
                        {pill}
                      </StatusBadge>
                    ))}
                  </div>
                )}
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <button
                  className="btn btn-danger"
                  disabled={runningAll || busyStep !== 0}
                  onClick={() => runStep(s.step)}
                >
                  {busyStep === s.step ? "Executing..." : `Execute Step ${s.step}`}
                </button>
                {s.step === 4 && leakedText && (
                  <button
                    className="btn btn-primary"
                    onClick={() => handleTraceLeak(leakedText)}
                  >
                    Paste Leaked Text into HQ Tracer
                  </button>
                )}
              </div>

              {s.step === 4 && tracerResult && (
                <div className="notice-bar mono" style={{ marginBottom: 0, fontSize: 11.5 }}>
                  {tracerResult.found
                    ? `DECODED LEAKER: Student=${tracerResult.student_id} | Seat=${tracerResult.seat_number} | IP=${tracerResult.ip_address}`
                    : tracerResult.error}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* SPLIT WORKSPACE: ATTACKER CONSOLE vs HQ TELEMETRY */}
      <div className="grid-2" style={{ gap: 16 }}>
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Attacker Console &amp; Captured Loot</span>
            <StatusBadge tone="warn">{attackerLogs.length} RESPONSES</StatusBadge>
          </div>
          {attackerLogs.length === 0 ? (
            <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Execute any step above to inspect the exact HTTP response and payload received by the attacker.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, maxHeight: 420, overflowY: "auto" }}>
              {attackerLogs.map((log) => (
                <div
                  key={log.id}
                  style={{
                    padding: 12,
                    background: "var(--bg-secondary)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 12,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                    <span className="mono" style={{ fontSize: 11.5, fontWeight: 700 }}>STEP {log.step}</span>
                    <StatusBadge tone={log.httpStatus >= 400 ? "ok" : "warn"}>HTTP {log.httpStatus}</StatusBadge>
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      fontSize: 11,
                      color: "var(--text-secondary)",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                    }}
                  >
                    {JSON.stringify(log.payload, null, 2)}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">HQ Silent Telemetry &amp; Counter-Trap</span>
            <StatusBadge tone="crit">{hqLogs.length} ALERTS</StatusBadge>
          </div>
          {hqLogs.length === 0 ? (
            <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
              HQ silent alerts, tripwires, and decoded leaker traces appear here in real time.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, maxHeight: 420, overflowY: "auto" }}>
              {hqLogs.map((log) => (
                <div
                  key={log.id}
                  style={{
                    padding: 12,
                    background: "var(--bg-secondary)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 12,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                    <span className="mono" style={{ fontSize: 11.5, fontWeight: 700 }}>{log.alert}</span>
                    <StatusBadge tone={log.severity === "CRITICAL" ? "crit" : "warn"}>{log.severity}</StatusBadge>
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      fontSize: 11,
                      color: "var(--text-secondary)",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                    }}
                  >
                    {JSON.stringify(log.telemetry, null, 2)}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
