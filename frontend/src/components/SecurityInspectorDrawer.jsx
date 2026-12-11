import React, { useEffect, useState } from "react";
import { ErrorBanner, LoadingState, StatusBadge } from "./UI";

export function SecurityInspectorView({ client, user }) {
  const [stateData, setStateData] = useState(null);
  const [activeStage, setActiveStage] = useState(1);
  const [hqSeed, setHqSeed] = useState("HQ-ENTROPY-9A7F");
  const [centerSeed, setCenterSeed] = useState("CTR001-ENTROPY-4C2B");
  const [observerSeed, setObserverSeed] = useState("OBS-LIVE-ENTROPY-2026");
  const [spoofHackerIp, setSpoofHackerIp] = useState(false);
  const [outageMode, setOutageMode] = useState(false);
  const [piece1, setPiece1] = useState("");
  const [piece2, setPiece2] = useState("");
  const [piece3, setPiece3] = useState("");
  const [shufflePreview, setShufflePreview] = useState(null);
  const [leakInput, setLeakInput] = useState("");
  const [leakResult, setLeakResult] = useState(null);
  const [merkleResult, setMerkleResult] = useState(null);
  const [judgeAudit, setJudgeAudit] = useState(null);
  const [lastAction, setLastAction] = useState(null);
  const [inspectedChannel, setInspectedChannel] = useState(null);
  const [s3CentreNum, setS3CentreNum] = useState(1);
  const [s3User, setS3User] = useState("centre_1");
  const [s3Pass, setS3Pass] = useState("CentrePass!11");
  const [s3Authed, setS3Authed] = useState(false);
  const [s3PaperAFailed, setS3PaperAFailed] = useState(false);
  const [s3ErrorReason, setS3ErrorReason] = useState("Paper A delivery error: corrupted bundle / network timeout");
  const [s3PaperBAuthorised, setS3PaperBAuthorised] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const isAdmin = user?.role === "admin";

  async function loadState(silent = false) {
    if (!silent) setLoading(true);
    setError("");
    try {
      const res = await client.securitySuiteState();
      setStateData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      if (!silent) setLoading(false);
    }
  }

  useEffect(() => {
    loadState(false);
    const timer = setInterval(() => loadState(true), 4000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (typeof client.subscribeSecurityEvents !== "function") return undefined;
    return client.subscribeSecurityEvents((evName) => {
      if (["kill_switch", "lockdown_cleared", "malicious_activity"].includes(evName)) {
        loadState(true);
      }
    });
  }, [client]);

  async function handleGenerateRam() {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteGenerateRam(
        hqSeed,
        centerSeed,
        observerSeed,
        Date.now() - 5000,
        "HW-CTR-001"
      );
      setStateData(res);
      const sh = await client.securitySuiteShufflePreview("STU-001", "STU-002");
      setShufflePreview(sh);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlockA() {
    setBusy(true);
    setError("");
    try {
      const subnetIp = spoofHackerIp ? "185.220.101.4" : "10.24.1.10";
      const res = await client.securitySuiteUnlockA(Date.now(), subnetIp);
      setLastAction({ code: res.verified ? "VERIFIED" : "FAILED", detail: `Paper A unlocked in RAM. SHA-256: ${res.reassembledSha256?.slice(0, 20)}...` });
      await loadState(true);
    } catch (err) {
      setLastAction({ code: "BLOCKED", detail: err.message });
      setError(err.message);
      await loadState(true);
    } finally {
      setBusy(false);
    }
  }

  async function handleMultipathDeliver(port = null) {
    setBusy(true);
    setError("");
    try {
      const subnetIp = spoofHackerIp ? "185.220.101.4" : "10.24.1.10";
      const res = await client.securitySuiteMultipathDeliver(port, subnetIp);
      setLastAction({
        code: "MULTIPATH_DELIVERED",
        detail: `Delivered port(s): ${(res.deliveredPorts || []).map((p) => `:${p}`).join(", ")}`,
      });
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleMultipathReassemble(simulateAfterStart = true) {
    setBusy(true);
    setError("");
    try {
      const subnetIp = spoofHackerIp ? "185.220.101.4" : "10.24.1.10";
      const releaseMs = Number(stateData?.ramStateView?.paperA?.multipath?.releaseEpochMs || 0);
      const nowMs = simulateAfterStart ? Math.max(Date.now(), releaseMs + 1000) : Date.now();
      const res = await client.securitySuiteMultipathReassemble(nowMs, subnetIp);
      setLastAction({
        code: res.verified ? "ALL_3_PORTS_CONVERGED" : "FAILED",
        detail: `ALL 3 PORTS CONVERGED — SHA-256 VERIFIED IN RAM (${res.reassembledSha256?.slice(0, 20)}...)`,
      });
      await loadState(true);
    } catch (err) {
      setLastAction({ code: "BLOCKED", detail: err.message });
      setError(err.message);
      await loadState(true);
    } finally {
      setBusy(false);
    }
  }

  async function handleSniffPort443() {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteRedTeam("sniff_port_443", "185.220.101.4");
      setLastAction(res);
      setError(res.detail || "422 INCOMPLETE_MULTIPATH_SHARDS: Cannot decrypt or verify SHA-256 with 1 of 3 channels");
      if (res.capturedPacket) {
        setInspectedChannel({
          port: res.capturedPacket.port,
          protocol: res.capturedPacket.protocol,
          title: "CAPTURED PORT 443 PACKET (1 OF 3 CHANNELS)",
          byteSize: res.capturedPacket.byteSize,
          sha256: res.capturedPacket.sha256,
          hexSnippet: res.capturedPacket.hexSnippet,
          blockedMessage: res.detail,
        });
      }
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleBypassTimelock() {
    setBusy(true);
    setError("");
    try {
      const releaseMs = Number(stateData?.ramStateView?.paperA?.multipath?.releaseEpochMs || Date.now() + 3600000);
      const earlyMs = Math.min(Date.now(), releaseMs - 60000);
      const mp = stateData?.ramStateView?.paperA?.multipath;
      const allDelivered = (mp?.channels || []).length === 3 && mp.channels.every((c) => c.status === "DELIVERED");
      if (allDelivered) {
        await client.securitySuiteMultipathReassemble(earlyMs, "10.24.1.10");
      } else {
        const res = await client.securitySuiteRedTeam("bypass_timelock", "10.24.1.10");
        setLastAction(res);
        setError(res.detail || "423 Locked: Pre-Exam Window (Time-Lock Active)");
      }
      await loadState(true);
    } catch (err) {
      const msg = err.message || "423 Locked: Pre-Exam Window (Time-Lock Active)";
      setLastAction({ code: "423_TIMELOCK_ACTIVE", detail: msg });
      setError(msg);
      await loadState(true);
    } finally {
      setBusy(false);
    }
  }

  async function handleOfflineUnlockB(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const subnetIp = spoofHackerIp ? "185.220.101.4" : "10.24.1.10";
      const res = await client.securitySuiteUnlockB(piece1, piece2, piece3, "HW-CTR-001", subnetIp);
      setLastAction({ code: "VERIFIED", detail: `Paper B unlocked offline in RAM. Integrity: ${String(res.verified)}` });
      await loadState(true);
    } catch (err) {
      setLastAction({ code: "BLOCKED", detail: err.message });
      setError(err.message);
      await loadState(true);
    } finally {
      setBusy(false);
    }
  }

  async function handleAttack(attackId, shardName = "bank_shard_03.enc") {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteRedTeam(attackId, "185.220.101.4", shardName);
      setLastAction(res);
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleKillSwitch(active) {
    setBusy(true);
    setError("");
    try {
      await client.securitySuiteKillSwitch(active);
      setLastAction({ code: active ? "LOCKDOWN_ACTIVE" : "LOCKDOWN_CLEARED", detail: active ? "Broadcasted EXAM SUSPENDED — MEMORY WIPED" : "Lockdown cleared" });
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDecodeWatermark() {
    setError("");
    setLeakResult(null);
    try {
      const res = await client.securitySuiteDecodeWatermark(leakInput);
      setLeakResult(res);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleLoadShuffle() {
    setError("");
    try {
      const sh = await client.securitySuiteShufflePreview("STU-001", "STU-002");
      setShufflePreview(sh);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleBlindSubmitDemo() {
    setBusy(true);
    setError("");
    try {
      await client.securitySuiteBlindSubmit("STU-001", "Q-001", "A", "A");
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleGradeOffline() {
    setBusy(true);
    setError("");
    try {
      await client.securitySuiteGradeOffline();
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyEd25519(tamper) {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteVerifyEd25519(tamper);
      setLastAction({ code: res.code, detail: res.detail });
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleEcdhHandshake() {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteEcdhHandshake();
      setLastAction({
        code: res.verified ? "ECDH_HKDF_VERIFIED" : "FAILED",
        detail: `${res.curve} | HKDF: ${res.hkdfKeyFingerprint} | Ephemeral PrivKeys Wiped: ${String(res.ephemeralPrivKeysWiped)}`,
      });
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleMerkleProof() {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteMerkleProof(16);
      setMerkleResult(res);
      setLastAction({
        code: res.verified ? "MERKLE_PROOF_VERIFIED" : "FAILED",
        detail: `Question #${res.questionNumber} inclusion verified across ${res.proofSteps?.length ?? 0} sibling hashes.`,
      });
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunJudgeAudit() {
    setBusy(true);
    setError("");
    try {
      const res = await client.securitySuiteRunJudgeAudit();
      setJudgeAudit(res);
      setLastAction({ code: res.summary, detail: `Executed all ${res.totalCount} cryptographic checks live.` });
      await loadState(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && !stateData) return <LoadingState label="Loading 4-Stage Security Inspector..." />;

  const tel = stateData?.telemetry || {};
  const disk = stateData?.diskStorageView || {};
  const ram = stateData?.ramStateView || {};
  const ver = stateData?.auditVerification;
  const ramKb = tel.ramAllocatedBytes ? (tel.ramAllocatedBytes / 1024).toFixed(2) : "0.00";
  const integrityVerified = Boolean(ram.paperA?.ramPreview?.integrityVerified || ram.paperB?.ramPreview?.integrityVerified);
  const maliciousLog = stateData?.maliciousActivityLog || [];

  const STAGES = [
    { id: 1, label: "1. HQ & RAM" },
    { id: 2, label: "2. Transit & Lock" },
    { id: 3, label: "3. Centre & Paper B" },
    { id: 4, label: maliciousLog.length > 0 ? `4. Malicious Activity (${maliciousLog.length})` : "4. Malicious Activity" },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="section-head" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 700, letterSpacing: "-0.01em" }}>SECURITY INSPECTOR</h1>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <StatusBadge tone="ok">Disk: {tel.diskWritesBytes ?? 0} B</StatusBadge>
          <StatusBadge tone={tel.ramAllocatedBytes > 0 ? "ok" : "info"}>
            RAM: {ramKb} KB · {tel.ramStatus || "IDLE"}
          </StatusBadge>
          <button className="btn btn-primary" onClick={handleRunJudgeAudit} disabled={busy}>Run 15-Point Audit</button>
          <button className="btn" onClick={() => handleAttack("restore_chain")} disabled={busy}>Reset</button>
          <button className="btn" onClick={() => loadState(true)} disabled={busy}>Refresh</button>
        </div>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {maliciousLog.length > 0 && activeStage !== 4 && (
        <div className="error-bar" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <span className="mono" style={{ fontSize: 12 }}>
            MALICIOUS ACTIVITY DETECTED ({maliciousLog.length}): Latest — {maliciousLog[0].alert} from {maliciousLog[0].attackerIp}
          </span>
          <button className="btn btn-danger" style={{ padding: "5px 12px", fontSize: 12 }} onClick={() => setActiveStage(4)}>
            View Malicious Activity
          </button>
        </div>
      )}

      {judgeAudit && (
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">AUDIT SCORECARD</span>
            <StatusBadge tone={judgeAudit.passedCount === judgeAudit.totalCount ? "ok" : "crit"}>
              {judgeAudit.summary}
            </StatusBadge>
          </div>
          <div className="grid-3 mono" style={{ gap: 8, fontSize: 11 }}>
            {judgeAudit.checks.map((c, i) => (
              <div key={i} style={{ padding: "6px 8px", border: "1px solid var(--border-subtle)", borderRadius: 6 }}>
                <span style={{ color: c.passed ? "var(--blue)" : "var(--red)", fontWeight: 700 }}>
                  {c.passed ? "PASS" : "FAIL"}
                </span>{" "}
                {c.name}
              </div>
            ))}
          </div>
        </div>
      )}

      {stateData?.observer_custodian_key && (
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">KEY 2 · OBSERVER CUSTODIAN</span>
            <StatusBadge tone="info">DISPATCHED</StatusBadge>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input readOnly className="input mono" style={{ flex: 1, fontSize: 11.5 }} value={stateData.observer_custodian_key} />
            <button
              type="button"
              className="btn"
              onClick={() => navigator.clipboard?.writeText(stateData.observer_custodian_key)}
            >
              Copy Key 2
            </button>
          </div>
        </div>
      )}

      {/* STAGE TABS */}
      <div className="grid-4" style={{ gap: 12, marginBottom: 0 }}>
        {STAGES.map((s) => (
          <button
            key={s.id}
            className={`btn ${activeStage === s.id ? "btn-primary" : ""}`}
            style={{
              padding: "14px 18px",
              fontSize: 14,
              fontWeight: 600,
              textAlign: "center",
            }}
            onClick={() => setActiveStage(s.id)}
          >
            {s.label}
          </button>
        ))}
      </div>

      {lastAction && (
        <div className="mono" style={{ padding: "10px 12px", border: "1px solid var(--border-subtle)", borderRadius: 8, background: "var(--bg-surface)", fontSize: 12 }}>
          <strong style={{ color: String(lastAction.code).includes("BROKEN") || String(lastAction.code).includes("TAMPER") || String(lastAction.code).includes("QUARANTINE") || String(lastAction.code).includes("TRIPWIRE") ? "var(--red)" : "var(--blue)" }}>
            [{lastAction.code}]
          </strong>{" "}
          {lastAction.detail}
        </div>
      )}

      {/* === STAGE 1 === */}
      {activeStage === 1 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">Entropy Seed &amp; RAM Generation</span>
              {stateData?.entropy?.combinedSeedHash && (
                <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  {stateData.entropy.combinedSeedHash.slice(0, 20)}...
                </span>
              )}
            </div>
            <div className="grid-3" style={{ gap: 10, marginBottom: 12 }}>
              <input className="input mono" value={hqSeed} onChange={(e) => setHqSeed(e.target.value)} placeholder="HQ Seed" />
              <input className="input mono" value={centerSeed} onChange={(e) => setCenterSeed(e.target.value)} placeholder="Centre Seed" />
              <input className="input mono" value={observerSeed} onChange={(e) => setObserverSeed(e.target.value)} placeholder="Observer Seed" aria-label="Observer Entropy" />
            </div>
            {isAdmin && (
              <button className="btn btn-primary" disabled={busy} onClick={handleGenerateRam}>
                Generate in RAM
              </button>
            )}
          </div>

          <div className="grid-2" style={{ gap: 12 }}>
            <div className="panel">
              <div className="panel-header">
                <span className="panel-title">Split-Brain DB</span>
                <StatusBadge tone="info">Mappings: {stateData?.splitBrain?.ramMappingCount ?? 0}</StatusBadge>
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", lineHeight: 1.55 }}>
                <div><strong>Store A:</strong> {stateData?.splitBrain?.storeA?.[0] ? `${stateData.splitBrain.storeA[0].randId}: ${stateData.splitBrain.storeA[0].questionText.slice(0, 48)}...` : "—"}</div>
                <div style={{ marginTop: 6 }}><strong>Store B:</strong> {stateData?.splitBrain?.storeB?.[0] ? `${stateData.splitBrain.storeB[0].optGroupId}: [${stateData.splitBrain.storeB[0].options.join(", ")}]` : "—"}</div>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <span className="panel-title">Decoy Shards &amp; Honeyfile</span>
                <StatusBadge tone={stateData?.honeyfile?.triggered ? "crit" : "ok"}>
                  {stateData?.honeyfile?.triggered ? "TRIGGERED" : "ARMED"}
                </StatusBadge>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 6, marginBottom: 10 }}>
                {(stateData?.decoyShards || []).map((sh) => (
                  <button
                    key={sh.shardName}
                    type="button"
                    className="btn mono"
                    style={{ padding: "4px 8px", fontSize: 10.5, textAlign: "left" }}
                    disabled={busy}
                    onClick={() => handleAttack("access_decoy", sh.shardName)}
                  >
                    {sh.shardName}
                  </button>
                ))}
              </div>
              <button className="btn btn-danger" disabled={busy} onClick={() => handleAttack("honeyfile_trap")}>Trigger Honeyfile</button>
            </div>
          </div>
        </div>
      )}

      {/* === STAGE 2 === */}
      {activeStage === 2 && (() => {
        const mp = ram.paperA?.multipath || { channels: [], converged: false, verifiedSha256: "" };
        const channels = mp.channels || [];
        const deliveredCount = channels.filter((c) => c.status === "DELIVERED").length;
        const converged = Boolean(mp.converged);

        return (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="panel">
              <div className="panel-header">
                <span className="panel-title">MULTI-PATH SPLIT DELIVERY ACROSS MULTIPLE PORTS</span>
                <StatusBadge tone={converged ? "ok" : deliveredCount === 3 ? "info" : "warn"}>
                  {converged ? "ALL 3 PORTS CONVERGED" : `${deliveredCount}/3 CHANNELS DELIVERED`}
                </StatusBadge>
              </div>

              {!ram.paperA?.generated ? (
                <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", padding: "12px 0" }}>
                  Generate Paper A in Stage 1 (1. HQ &amp; RAM) first to split and route packets across :443, :8443, and :9443.
                </div>
              ) : (
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "minmax(170px, 0.9fr) minmax(280px, 1.8fr) minmax(220px, 1.1fr)",
                    gap: 12,
                    alignItems: "stretch",
                  }}
                >
                  {/* LEFT: CENTRAL HQ */}
                  <div
                    style={{
                      padding: 14,
                      background: "var(--bg-secondary)",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: 8,
                      display: "flex",
                      flexDirection: "column",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>SOURCE</div>
                      <div style={{ fontSize: 14, fontWeight: 700, color: "var(--text-primary)" }}>Central HQ</div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 6, wordBreak: "break-all" }}>
                        FP: {ram.paperA?.fingerprintSha256?.slice(0, 18)}...
                      </div>
                    </div>
                    <button
                      className="btn btn-primary"
                      disabled={busy || deliveredCount === 3}
                      onClick={() => handleMultipathDeliver(null)}
                    >
                      {deliveredCount === 3 ? "All 3 Ports Delivered" : "Transmit All 3 Ports"}
                    </button>
                  </div>

                  {/* CENTER: 3 PARALLEL PORT CHANNELS */}
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {channels.map((ch) => (
                      <div
                        key={ch.port}
                        role="button"
                        tabIndex={0}
                        onClick={() => setInspectedChannel(ch)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") setInspectedChannel(ch);
                        }}
                        style={{
                          padding: "10px 12px",
                          background: "var(--bg-secondary)",
                          border: inspectedChannel?.port === ch.port ? "1px solid var(--blue)" : "1px solid var(--border-subtle)",
                          borderRadius: 12,
                          cursor: "pointer",
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 10,
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div className="mono" style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-primary)" }}>
                            {ch.title}
                          </div>
                          <div className="mono" style={{ fontSize: 10.5, color: "var(--text-secondary)", marginTop: 2, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {ch.byteSize} bytes · {ch.hexSnippet.slice(0, 22)}... · Click to inspect hex
                          </div>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                          <StatusBadge tone={ch.status === "DELIVERED" ? "ok" : "warn"}>
                            {ch.status === "DELIVERED" ? "DELIVERED" : "IN TRANSIT"}
                          </StatusBadge>
                          {ch.status !== "DELIVERED" && (
                            <button
                              type="button"
                              className="btn"
                              style={{ padding: "3px 8px", fontSize: 11 }}
                              disabled={busy}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleMultipathDeliver(ch.port);
                              }}
                            >
                              Send
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* RIGHT: CENTER SERVER RAM GATE */}
                  <div
                    style={{
                      padding: 14,
                      background: "var(--bg-secondary)",
                      border: converged ? "1px solid rgba(16, 185, 129, 0.45)" : "1px solid var(--border-subtle)",
                      borderRadius: 14,
                      display: "flex",
                      flexDirection: "column",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>CONVERGENCE GATE</div>
                      <div style={{ fontSize: 14, fontWeight: 700, color: converged ? "var(--green)" : "var(--text-primary)" }}>
                        Center Server RAM Gate
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: converged ? "var(--green)" : "var(--text-secondary)", marginTop: 6 }}>
                        {converged
                          ? `ALL 3 PORTS CONVERGED — SHA-256 VERIFIED IN RAM (${mp.verifiedSha256.slice(0, 14)}...)`
                          : deliveredCount < 3
                            ? `Waiting for ${3 - deliveredCount} more channel(s) before RAM decryption`
                            : "All 3 channels arrived · Ready for Time-Lock & SHA-256 check"}
                      </div>
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      <button
                        className="btn btn-primary"
                        disabled={busy}
                        onClick={() => handleMultipathReassemble(true)}
                      >
                        Converge &amp; Verify in RAM
                      </button>
                      <button
                        className="btn btn-danger"
                        disabled={busy}
                        onClick={handleSniffPort443}
                      >
                        Sniff Single Port (:443)
                      </button>
                      <button
                        className="btn"
                        disabled={busy}
                        onClick={handleBypassTimelock}
                      >
                        Bypass Time-Lock
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {inspectedChannel && (
              <div className="drawer-backdrop" onClick={() => setInspectedChannel(null)}>
                <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
                    <strong className="mono" style={{ fontSize: 13 }}>PACKET HEX INSPECTOR · :{inspectedChannel.port}</strong>
                    <button className="btn" onClick={() => setInspectedChannel(null)}>Close</button>
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 10 }}>
                    <div><strong>Channel:</strong> {inspectedChannel.title}</div>
                    <div><strong>Protocol:</strong> {inspectedChannel.protocol}</div>
                    <div><strong>Payload Size:</strong> {inspectedChannel.byteSize} bytes</div>
                    <div><strong>Channel SHA-256:</strong> {inspectedChannel.sha256 || "—"}</div>
                  </div>
                  {inspectedChannel.blockedMessage && (
                    <div className="error-bar mono" style={{ fontSize: 11.5 }}>
                      {inspectedChannel.blockedMessage}
                    </div>
                  )}
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>
                    RAW CAPTURED HEX SNIPPET (ZERO PLAINTEXT)
                  </div>
                  <pre
                    className="mono"
                    style={{
                      padding: 12,
                      background: "var(--bg-secondary)",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: 6,
                      fontSize: 11,
                      color: "var(--text-primary)",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                      margin: 0,
                    }}
                  >
                    {inspectedChannel.hexSnippet}
                  </pre>
                </div>
              </div>
            )}

            <div className="grid-2" style={{ gap: 12 }}>
              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">Anti-Replay &amp; Rolling 15s Session Key</span>
                  <StatusBadge tone={stateData?.rollingSession?.revoked ? "crit" : "ok"}>
                    {stateData?.rollingSession?.revoked ? "REVOKED" : "ACTIVE (15s)"}
                  </StatusBadge>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 10 }}>
                  Token: {stateData?.rollingSession?.token?.slice(0, 20)}...
                </div>
                <button className="btn" disabled={busy} onClick={() => handleAttack("replay_clone")}>
                  Replay / Clone Session Token
                </button>
              </div>

              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">Geo-Subnet Perimeter Lock (10.24.0.0/16)</span>
                  <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, cursor: "pointer" }}>
                    <input type="checkbox" checked={spoofHackerIp} onChange={(e) => setSpoofHackerIp(e.target.checked)} />
                    Spoof Remote Hacker IP
                  </label>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 10 }}>
                  Active Source Subnet: {spoofHackerIp ? "185.220.101.4 (UNAUTHORIZED)" : "10.24.1.10 (AUTHORIZED)"}
                </div>
                <button className="btn" disabled={busy} onClick={() => handleAttack("spoof_subnet")}>
                  Test Perimeter Violation
                </button>
              </div>
            </div>

            <div className="grid-2" style={{ gap: 12 }}>
              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">Ed25519 Digital Manifest Signature</span>
                  <StatusBadge tone="info">Ed25519</StatusBadge>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 10 }}>
                  Sig: {stateData?.ed25519ManifestSigB64 ? stateData.ed25519ManifestSigB64.slice(0, 28) + "..." : "Generate papers in Stage 1"}
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button className="btn btn-primary" disabled={busy || !ram.paperA?.generated} onClick={() => handleVerifyEd25519(false)}>
                    Verify Ed25519 Signature
                  </button>
                  <button className="btn btn-danger" disabled={busy || !ram.paperA?.generated} onClick={() => handleVerifyEd25519(true)}>
                    Simulate MitM Payload Tamper
                  </button>
                </div>
              </div>

              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">ECDH Forward-Secrecy Handshake (P-256 + HKDF)</span>
                  <StatusBadge tone={stateData?.ecdhSession?.verified ? "ok" : "info"}>
                    {stateData?.ecdhSession?.ephemeralPrivKeysWiped ? "PRIVKEYS WIPED" : "READY"}
                  </StatusBadge>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 10 }}>
                  {stateData?.ecdhSession
                    ? `HKDF-SHA256: ${stateData.ecdhSession.hkdfKeyFingerprint} | Ephemeral Keys: WIPED`
                    : "Establish ephemeral P-256 ECDH session key"}
                </div>
                <button className="btn btn-primary" disabled={busy} onClick={handleEcdhHandshake}>
                  Run ECDH Forward-Secrecy Handshake
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {/* === STAGE 3 === */}
      {activeStage === 3 && (() => {
        const s3CentreId = `CTR-${String(s3CentreNum).padStart(3, "0")}`;
        const paperBUnlocked = Boolean(ram.paperB?.unlockedInRam);

        async function handleS3Login(e) {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            const res = await fetch("/api/v1/auth/login", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ username: s3User.trim(), password: s3Pass }),
            });
            const payload = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(payload.error || "Invalid centre credentials");
            if (payload.centre_id && payload.centre_id !== s3CentreId) {
              throw new Error(`Credentials belong to ${payload.centre_id}, not ${s3CentreId}`);
            }
            setS3Authed(true);
            setLastAction({ code: "CENTRE_AUTH_OK", detail: `Authenticated ${s3CentreId} operator (${s3User.trim()}).` });
          } catch (err) {
            setError(err.message);
          } finally {
            setBusy(false);
          }
        }

        function handleS3ReportPaperAError(e) {
          e.preventDefault();
          setS3PaperAFailed(true);
          setS3PaperBAuthorised(false);
          setLastAction({
            code: "PAPER_A_DELIVERY_FAILED",
            detail: `${s3CentreId}: ${s3ErrorReason.trim() || "Delivery error"}. Authorise and send Paper B.`,
          });
        }

        return (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {!s3Authed ? (
              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">1. Centre Credentials Gate</span>
                  <StatusBadge tone="info">{s3CentreId}</StatusBadge>
                </div>
                <form onSubmit={handleS3Login} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div className="grid-3" style={{ gap: 10 }}>
                    <div>
                      <label style={{ display: "block", fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 4 }}>Centre (001–500)</label>
                      <input
                        type="number"
                        min={1}
                        max={500}
                        className="input mono"
                        value={s3CentreNum}
                        onChange={(e) => setS3CentreNum(Math.max(1, Math.min(500, Number(e.target.value) || 1)))}
                        required
                      />
                    </div>
                    <div>
                      <label style={{ display: "block", fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 4 }}>Operator Username</label>
                      <input className="input mono" value={s3User} onChange={(e) => setS3User(e.target.value)} required />
                    </div>
                    <div>
                      <label style={{ display: "block", fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 4 }}>Password</label>
                      <input type="password" className="input mono" value={s3Pass} onChange={(e) => setS3Pass(e.target.value)} required />
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                    <button type="submit" className="btn btn-primary" disabled={busy}>
                      {busy ? "Verifying..." : `Authenticate ${s3CentreId}`}
                    </button>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      CTR-001: centre_1 / CentrePass!11 · Admin: admin / admin123
                    </span>
                  </div>
                </form>
              </div>
            ) : (
              <>
                <div className="panel" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    <strong className="mono" style={{ fontSize: 13 }}>{s3CentreId}</strong>
                    <StatusBadge tone="ok">OPERATOR: {s3User}</StatusBadge>
                    <StatusBadge tone={s3PaperAFailed ? "crit" : "ok"}>
                      PAPER A: {s3PaperAFailed ? "FAILED" : "DELIVERED"}
                    </StatusBadge>
                    <StatusBadge tone={paperBUnlocked ? "ok" : s3PaperBAuthorised ? "info" : "warn"}>
                      PAPER B: {paperBUnlocked ? "SENT & ACTIVE" : s3PaperBAuthorised ? "AUTHORISED" : "STANDBY"}
                    </StatusBadge>
                  </div>
                  <button
                    className="btn"
                    onClick={() => {
                      setS3Authed(false);
                      setS3PaperAFailed(false);
                      setS3PaperBAuthorised(false);
                    }}
                  >
                    Lock Centre
                  </button>
                </div>

                {/* PAPER A DELIVERY ERROR -> SEND PAPER B */}
                <div className="panel" style={{ borderColor: s3PaperAFailed ? "rgba(220, 38, 38, 0.35)" : undefined }}>
                  <div className="panel-header">
                    <span className="panel-title">2. Paper A Delivery Error → Send Paper B</span>
                    <StatusBadge tone={s3PaperAFailed ? "crit" : "info"}>
                      {s3PaperAFailed ? "FALLBACK REQUIRED" : "PAPER A OK"}
                    </StatusBadge>
                  </div>

                  {!s3PaperAFailed ? (
                    <form onSubmit={handleS3ReportPaperAError} style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                      <input
                        className="input mono"
                        style={{ flex: "1 1 260px" }}
                        value={s3ErrorReason}
                        onChange={(e) => setS3ErrorReason(e.target.value)}
                        placeholder="Describe Paper A delivery error..."
                        required
                      />
                      <button type="submit" className="btn btn-danger" disabled={busy}>
                        Simulate Paper A Delivery Error
                      </button>
                    </form>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <div className="error-bar mono" style={{ marginBottom: 0 }}>
                        Paper A failed at {s3CentreId} ({s3ErrorReason}). Authorise and send Paper B below.
                      </div>

                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                        <button
                          type="button"
                          className="btn"
                          disabled={busy || s3PaperBAuthorised}
                          onClick={() => {
                            setS3PaperBAuthorised(true);
                            setLastAction({ code: "PAPER_B_AUTHORISED", detail: `Paper B authorised for ${s3CentreId}. Enter 3 shares to send & unlock Paper B.` });
                          }}
                        >
                          {s3PaperBAuthorised ? "1. Paper B Authorised" : "1. Authorise Paper B"}
                        </button>
                        <button
                          type="button"
                          className="btn"
                          disabled={busy}
                          onClick={() => {
                            setS3PaperAFailed(false);
                            setS3PaperBAuthorised(false);
                          }}
                        >
                          Reset Error
                        </button>
                      </div>

                      {s3PaperBAuthorised && !paperBUnlocked && (
                        <form onSubmit={handleOfflineUnlockB} style={{ display: "flex", flexDirection: "column", gap: 8, padding: 12, background: "var(--bg-secondary)", borderRadius: 6, border: "1px solid var(--border-subtle)" }}>
                          <div className="mono" style={{ fontSize: 11.5, color: "var(--text-primary)", fontWeight: 600 }}>
                            2. SEND &amp; UNLOCK PAPER B (3 KEY SHARES)
                          </div>
                          <input className="input mono" placeholder="Piece 1 (Center)" value={piece1} onChange={(e) => setPiece1(e.target.value)} required />
                          <input className="input mono" placeholder="Piece 2 (Observer)" value={piece2} onChange={(e) => setPiece2(e.target.value)} required />
                          <input className="input mono" placeholder="Piece 3 (HQ)" value={piece3} onChange={(e) => setPiece3(e.target.value)} required />
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                            <button type="submit" className="btn btn-primary" disabled={busy}>Send &amp; Unlock Paper B</button>
                            {disk.demoShares?.piece1Center && (
                              <button
                                type="button"
                                className="btn"
                                onClick={() => {
                                  setPiece1(disk.demoShares.piece1Center);
                                  setPiece2(disk.demoShares.piece2Observer);
                                  setPiece3(disk.demoShares.piece3HQ);
                                }}
                              >
                                Load 3 Shares
                              </button>
                            )}
                          </div>
                        </form>
                      )}

                      {paperBUnlocked && (
                        <div className="notice-bar mono" style={{ marginBottom: 0 }}>
                          PAPER B SENT &amp; ACTIVE IN RAM ({ram.paperB?.ramPreview?.reassembledSha256?.slice(0, 16)}...)
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* DISK & MERKLE CHECKS */}
                <div className="grid-2" style={{ gap: 12 }}>
                  <div className="panel">
                    <div className="panel-header">
                      <span className="panel-title">Disk Storage (Zero Plaintext)</span>
                      <StatusBadge tone="info">{disk.hwIdLock || "HW-CTR-001"}</StatusBadge>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", lineHeight: 1.6, wordBreak: "break-all", marginBottom: 10 }}>
                      <div>Paper B: {disk.paperBWiped ? `WIPED (${disk.paperBWipeReason})` : (disk.paperBCiphertextSample || "—")}</div>
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button className="btn" disabled={busy} onClick={() => handleAttack("server_breach")}>Simulate Breach</button>
                      <button className="btn" disabled={busy} onClick={() => handleAttack("single_key_unlock")}>Single-Key Unlock</button>
                    </div>
                  </div>

                  <div className="panel">
                    <div className="panel-header">
                      <span className="panel-title">Merkle Inclusion Proof</span>
                      <StatusBadge tone={merkleResult?.verified ? "ok" : "info"}>
                        {merkleResult?.verified ? "VERIFIED" : "SHA-256 TREE"}
                      </StatusBadge>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 10, wordBreak: "break-all" }}>
                      Root: {stateData?.merkleRoot ? `${stateData.merkleRoot.slice(0, 28)}...` : "—"}
                    </div>
                    <button className="btn btn-primary" disabled={busy || !stateData?.merkleRoot} onClick={handleMerkleProof}>
                      Verify Q#17 Proof
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        );
      })()}

      {/* === STAGE 4: MALICIOUS ACTIVITY === */}
      {activeStage === 4 && (
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">MALICIOUS ACTIVITY MONITOR (EXTERNAL ATTACK ARENA)</span>
            <StatusBadge tone={maliciousLog.length > 0 ? "crit" : "ok"}>
              {maliciousLog.length > 0 ? `${maliciousLog.length} EVENTS` : "NO ATTACKS"}
            </StatusBadge>
          </div>
          {maliciousLog.length === 0 ? (
            <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", padding: "12px 0" }}>
              No external malicious activity detected yet. Attacks triggered from the Attack Arena (port 5174) appear here in real time.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {maliciousLog.map((ev) => (
                <div
                  key={ev.id}
                  style={{
                    padding: 14,
                    background: "var(--bg-secondary)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 12,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 6 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <StatusBadge tone={ev.severity === "CRITICAL" ? "crit" : "warn"}>{ev.severity}</StatusBadge>
                      <strong className="mono" style={{ fontSize: 12.5 }}>{ev.alert}</strong>
                      <StatusBadge tone="info">STEP {ev.step} · {ev.mode}</StatusBadge>
                    </div>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      IP: {ev.attackerIp} · {String(ev.timestamp || "").slice(11, 19)} UTC
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginBottom: 8 }}>
                    {ev.detail}
                  </div>
                  {ev.pills?.length > 0 && (
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      {ev.pills.map((p) => (
                        <StatusBadge key={p} tone={ev.blocked ? "ok" : "crit"}>{p}</StatusBadge>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

    </div>
  );
}
