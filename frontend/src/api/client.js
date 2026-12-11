/**
 * Ghost Paper API Client
 * Keeps access/refresh tokens strictly in memory (never localStorage/sessionStorage).
 */

const API_BASE = "";

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export class GhostPaperClient {
  constructor(onSessionExpired) {
    this.accessToken = null;
    this.refreshToken = null;
    this.onSessionExpired = onSessionExpired;
    this._refreshPromise = null;
  }

  setTokens(accessToken, refreshToken) {
    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
  }

  clearTokens() {
    this.accessToken = null;
    this.refreshToken = null;
    this._refreshPromise = null;
  }

  async request(path, options = {}, allowRefresh = true) {
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    if (this.accessToken) {
      headers.Authorization = `Bearer ${this.accessToken}`;
    }

    const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
    if (res.status === 401 && allowRefresh && this.refreshToken && !path.startsWith("/api/v1/auth/")) {
      const refreshed = await this.tryRefresh();
      if (refreshed) {
        return this.request(path, options, false);
      }
      this.clearTokens();
      if (this.onSessionExpired) this.onSessionExpired();
    }

    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }

    if (!res.ok) {
      const err = new ApiError(data.error || `Request failed (${res.status})`, res.status);
      if (data.validation_report) err.validationReport = data.validation_report;
      throw err;
    }
    return data;
  }

  async tryRefresh() {
    if (this._refreshPromise) {
      return this._refreshPromise;
    }
    this._refreshPromise = (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: this.refreshToken }),
        });
        if (!res.ok) return false;
        const data = await res.json();
        this.setTokens(data.access_token, data.refresh_token);
        return true;
      } catch {
        return false;
      } finally {
        this._refreshPromise = null;
      }
    })();
    return this._refreshPromise;
  }

  health() {
    return this.request("/health", { method: "GET" }, false);
  }

  login(username, password, mfaCode) {
    const payload = { username, password };
    if (mfaCode && mfaCode.trim()) payload.mfa_code = mfaCode.trim();
    return this.request("/api/v1/auth/login", { method: "POST", body: JSON.stringify(payload) }, false);
  }

  demoCredentials() {
    return this.request("/api/v1/auth/demo-credentials", { method: "GET" }, false);
  }

  devAutoLogin() {
    return this.request("/api/v1/auth/dev-auto-login", { method: "POST", body: "{}" }, false);
  }

  logout() {
    return this.request("/api/v1/auth/logout", { method: "POST" }, false);
  }

  me() {
    return this.request("/api/v1/auth/me", { method: "GET" });
  }

  commandOverview() {
    return this.request("/api/v1/command/overview", { method: "GET" });
  }

  commandCentres(offset = 0, limit = 50, search = "", filter = "all") {
    const q = new URLSearchParams({ offset: String(offset), limit: String(limit), search, filter });
    return this.request(`/api/v1/command/centres?${q.toString()}`, { method: "GET" });
  }

  subscribeCommandStream({ getLastSeqId, onStatus, onEvent }) {
    let stopped = false;
    let controller = null;
    let attempt = 0;

    const connect = async () => {
      while (!stopped) {
        controller = new AbortController();
        const headers = { Accept: "text/event-stream" };
        if (this.accessToken) {
          headers.Authorization = `Bearer ${this.accessToken}`;
        }
        const lastSeq = typeof getLastSeqId === "function" ? Number(getLastSeqId() || 0) : 0;
        if (lastSeq > 0) {
          headers["Last-Event-ID"] = String(lastSeq);
        }

        try {
          const res = await fetch(`${API_BASE}/api/v1/command/stream`, {
            method: "GET",
            headers,
            signal: controller.signal,
          });
          if (res.status === 401 && this.refreshToken) {
            const ok = await this.tryRefresh();
            if (ok) continue;
          }
          if (!res.ok || !res.body) {
            throw new Error(`SSE HTTP ${res.status}`);
          }

          attempt = 0;
          onStatus?.("LIVE");
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";

          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const blocks = buffer.split("\n\n");
            buffer = blocks.pop() || "";
            for (const block of blocks) {
              if (!block.trim() || block.startsWith(":")) continue;
              let evName = "message";
              let evId = null;
              const dataLines = [];
              for (const line of block.split("\n")) {
                if (line.startsWith("id:")) evId = line.slice(3).trim();
                else if (line.startsWith("event:")) evName = line.slice(6).trim();
                else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
              }
              if (dataLines.length > 0) {
                try {
                  const parsed = JSON.parse(dataLines.join("\n"));
                  onEvent?.(evName, parsed, evId);
                } catch {
                  // ignore malformed frame
                }
              }
            }
          }
        } catch {
          if (stopped) break;
        }

        if (stopped) break;
        attempt += 1;
        onStatus?.(attempt >= 2 ? "OFFLINE" : "RECONNECTING");
        const delay = Math.min(5000, 1000 * attempt);
        await new Promise((r) => setTimeout(r, delay));
        if (!stopped) onStatus?.("RECONNECTING");
      }
    };

    connect();
    return () => {
      stopped = true;
      if (controller) controller.abort();
    };
  }

  commandCentreTimeline(centreId) {
    return this.request(`/api/v1/command/centres/${encodeURIComponent(centreId)}/timeline`, { method: "GET" });
  }

  reportCentreIncident(centreId, reason) {
    return this.request(`/api/v1/command/centres/${encodeURIComponent(centreId)}/report-incident`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  }

  authoriseCentrePaperB(centreId, activationRequestId) {
    return this.request(`/api/v1/command/centres/${encodeURIComponent(centreId)}/authorise-b`, {
      method: "POST",
      body: JSON.stringify({ activation_request_id: activationRequestId }),
    });
  }

  activateCentrePaperB(centreId) {
    return this.request(`/api/v1/command/centres/${encodeURIComponent(centreId)}/activate-b`, {
      method: "POST",
      body: "{}",
    });
  }

  updateIncidentStatus(incidentId, status, notes) {
    return this.request(`/api/v1/command/incidents/${encodeURIComponent(incidentId)}/status`, {
      method: "POST",
      body: JSON.stringify({ status, notes }),
    });
  }

  paperTrackerOverview({ centreId = "", paperVariant = "", severity = "", since = "", limit = 200 } = {}) {
    const q = new URLSearchParams();
    if (centreId) q.set("centre_id", centreId);
    if (paperVariant) q.set("paper_variant", paperVariant);
    if (severity) q.set("severity", severity);
    if (since) q.set("since", since);
    q.set("limit", String(limit));
    return this.request(`/api/v1/paper-tracker/overview?${q.toString()}`, { method: "GET" });
  }

  aiMonitorStatus() {
    return this.request("/api/v1/ai-monitor/status", { method: "GET" });
  }

  investigatePaperTrackerAlert(alertId, investigationStatus, notes, restoreDevice = false) {
    return this.request(`/api/v1/paper-tracker/alerts/${encodeURIComponent(alertId)}/investigate`, {
      method: "POST",
      body: JSON.stringify({
        investigation_status: investigationStatus,
        notes,
        restore_device: restoreDevice,
      }),
    });
  }

  vaultOverview() {
    return this.request("/api/v1/vault/overview", { method: "GET" });
  }

  generatePapers(paperType, centreCount) {
    return this.request("/api/v1/vault/generate", {
      method: "POST",
      body: JSON.stringify({ paper_type: paperType, centre_count: centreCount }),
    });
  }

  approvePaper(paperId) {
    return this.request("/api/v1/vault/approve", {
      method: "POST",
      body: JSON.stringify({ paper_id: paperId }),
    });
  }

  trusteeDevCodes() {
    return this.request("/api/v1/trustees/dev-codes", { method: "GET" });
  }

  trusteeStatus(paperId, variant = "A") {
    const params = new URLSearchParams();
    if (paperId) params.set("paper_id", paperId);
    if (variant) params.set("variant", variant);
    const q = params.toString() ? `?${params.toString()}` : "";
    return this.request(`/api/v1/trustees/status${q}`, { method: "GET" });
  }

  trusteeApprove(paperId, variant = "A", approvalCode = "") {
    const payload = { paper_id: paperId, variant };
    if (approvalCode && approvalCode.trim()) {
      payload.approval_code = approvalCode.trim();
    }
    return this.request("/api/v1/trustees/approve", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  declarePaperAFailure(reason) {
    return this.request("/api/v1/emergency/declare-a-failure", {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  }

  authorisePaperB(replacementRequestId) {
    return this.request("/api/v1/emergency/authorise-b", {
      method: "POST",
      body: JSON.stringify({ replacement_request_id: replacementRequestId }),
    });
  }

  releasePaperB() {
    return this.request("/api/v1/emergency/release-b", { method: "POST", body: "{}" });
  }

  thresholdDemo(paperId, shareIndices) {
    return this.request("/api/v1/trustees/threshold-demo", {
      method: "POST",
      body: JSON.stringify({ paper_id: paperId, share_indices: shareIndices }),
    });
  }

  workflowStatus() {
    return this.request("/api/v1/workflow/status", { method: "GET" });
  }

  downloadDemoCsv() {
    return this.request("/api/v1/workflow/vault/demo-csv", { method: "GET" });
  }

  validateCsv(csvText, enforceStandard3000 = true) {
    return this.request("/api/v1/workflow/vault/validate", {
      method: "POST",
      body: JSON.stringify({ csv_text: csvText, enforce_standard_3000: enforceStandard3000 }),
    });
  }

  uploadCsv(csvText, filename = "uploaded.csv", enforceStandard3000 = true) {
    return this.request("/api/v1/workflow/vault/upload", {
      method: "POST",
      body: JSON.stringify({ csv_text: csvText, filename, enforce_standard_3000: enforceStandard3000 }),
    });
  }

  validateDataset(records, enforceStandard3000 = true) {
    return this.request("/api/v1/workflow/vault/validate", {
      method: "POST",
      body: JSON.stringify({ records, enforce_standard_3000: enforceStandard3000 }),
    });
  }

  uploadDataset(records, enforceStandard3000 = true) {
    return this.request("/api/v1/workflow/vault/upload", {
      method: "POST",
      body: JSON.stringify({ records, enforce_standard_3000: enforceStandard3000 }),
    });
  }

  loadDemoDataset() {
    return this.request("/api/v1/workflow/vault/load-demo", { method: "POST", body: "{}" });
  }

  runDemoCeremony() {
    return this.request("/api/v1/workflow/demo-ceremony", { method: "POST", body: "{}" });
  }

  generateBalancedPapers(centreCount, variant = "A", options = {}) {
    const payload = { centre_count: centreCount, variant };
    if (options.todayIsExamDay !== undefined) {
      payload.today_is_exam_day = Boolean(options.todayIsExamDay);
    }
    return this.request("/api/v1/workflow/generate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  workflowCentres(offset = 0, limit = 50, search = "") {
    const q = new URLSearchParams({ offset: String(offset), limit: String(limit), search });
    return this.request(`/api/v1/workflow/centres?${q.toString()}`, { method: "GET" });
  }

  setReleaseTime(offsetSeconds) {
    return this.request("/api/v1/workflow/release-time", {
      method: "POST",
      body: JSON.stringify({ offset_seconds: offsetSeconds }),
    });
  }

  lockBalancedGeneration() {
    return this.request("/api/v1/workflow/generate/lock", { method: "POST", body: "{}" });
  }

  verifyMerkleCentre(centreId) {
    return this.request(`/api/v1/workflow/merkle/verify?centre_id=${encodeURIComponent(centreId)}`, { method: "GET" });
  }

  simulateMerkleTamper(centreId) {
    return this.request("/api/v1/workflow/merkle/tamper-sim", {
      method: "POST",
      body: JSON.stringify({ centre_id: centreId }),
    });
  }

  runDemoExportQuorum(centreId) {
    return this.request("/api/v1/workflow/demo-export-quorum", {
      method: "POST",
      body: JSON.stringify({ centre_id: centreId }),
    });
  }

  decryptApprovedPaper(centreId) {
    return this.request("/api/v1/workflow/export/decrypt", {
      method: "POST",
      body: JSON.stringify({ centre_id: centreId }),
    });
  }

  dispatchCentres(variant = "") {
    return this.request("/api/v1/workflow/dispatch", {
      method: "POST",
      body: JSON.stringify(variant ? { variant } : {}),
    });
  }

  centreStatus(centreId) {
    return this.request(`/api/v1/centre/status?centre_id=${encodeURIComponent(centreId)}`, { method: "GET" });
  }

  centreVerifyFull(centreId) {
    return this.request("/api/v1/centre/verify", {
      method: "POST",
      body: JSON.stringify({ centre_id: centreId }),
    });
  }

  centreVerifyMerkle(centreId) {
    return this.request("/api/v1/centre/verify-merkle", {
      method: "POST",
      body: JSON.stringify({ centre_id: centreId }),
    });
  }

  centreUnlockOnline(centreId, keysOrIndices = [1, 2, 3]) {
    const isKeyStrings = Array.isArray(keysOrIndices) && typeof keysOrIndices[0] === "string";
    return this.request("/api/v1/centre/unlock-online", {
      method: "POST",
      body: JSON.stringify(
        isKeyStrings
          ? { centre_id: centreId, keys: keysOrIndices }
          : { centre_id: centreId, shard_indices: keysOrIndices }
      ),
    });
  }

  centreUnlockOffline(centreId, tokenB64 = null) {
    const body = { centre_id: centreId };
    if (tokenB64) body.token_b64 = tokenB64;
    return this.request("/api/v1/centre/unlock-offline", { method: "POST", body: JSON.stringify(body) });
  }

  centreWipe(centreId) {
    return this.request("/api/v1/centre/wipe", { method: "POST", body: JSON.stringify({ centre_id: centreId }) });
  }

  studentStart(centreId, seatId, studentId = "", variant = "A") {
    return this.request("/api/v1/student/start", {
      method: "POST",
      body: JSON.stringify({ centre_id: centreId, seat_id: seatId, student_id: studentId || seatId, variant }),
    });
  }

  studentQuestion(examSessionId, index) {
    return this.request(
      `/api/v1/student/question?exam_session_id=${encodeURIComponent(examSessionId)}&index=${index}`,
      { method: "GET" }
    );
  }

  studentAnswer(examSessionId, index, option) {
    return this.request("/api/v1/student/answer", {
      method: "POST",
      body: JSON.stringify({ exam_session_id: examSessionId, index, option }),
    });
  }

  studentViolation(examSessionId, violationType) {
    return this.request("/api/v1/student/violation", {
      method: "POST",
      body: JSON.stringify({ exam_session_id: examSessionId, violation_type: violationType }),
    });
  }

  studentEnd(examSessionId) {
    return this.request("/api/v1/student/end", {
      method: "POST",
      body: JSON.stringify({ exam_session_id: examSessionId }),
    });
  }

  runRedTeam(attackId) {
    return this.request("/api/v1/red-team/run", {
      method: "POST",
      body: JSON.stringify({ attack_id: attackId }),
    });
  }

  auditChain() {
    return this.request("/api/v1/audit/chain", { method: "GET" });
  }

  _antiReplayHeaders() {
    const nonce = (typeof crypto !== "undefined" && crypto.randomUUID)
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    return {
      "X-Nonce": nonce,
      "X-Timestamp": String(Date.now()),
      "X-Device-Fingerprint": typeof navigator !== "undefined" ? `${navigator.platform || "web"}-${navigator.language || "en"}` : "client-fp",
    };
  }

  securitySuiteState() {
    return this.request("/api/v1/security-suite/state", { method: "GET" });
  }

  securitySuiteGenerateRam(hqSeed, centerSeed, observerSeed, releaseEpochMs, hwId = "HW-CTR-001") {
    return this.request("/api/v1/security-suite/generate-ram", {
      method: "POST",
      body: JSON.stringify({
        hq_seed: hqSeed,
        center_seed: centerSeed,
        observer_seed: observerSeed,
        release_epoch_ms: releaseEpochMs,
        hw_id: hwId,
      }),
    });
  }

  securitySuiteUnlockA(nowEpochMs, subnetIp = "10.24.1.10") {
    return this.request("/api/v1/security-suite/unlock-a", {
      method: "POST",
      headers: { ...this._antiReplayHeaders(), "X-Center-Subnet": subnetIp },
      body: JSON.stringify({ now_epoch_ms: nowEpochMs, subnet_ip: subnetIp }),
    });
  }

  securitySuiteMultipathDeliver(port = null, subnetIp = "10.24.1.10") {
    return this.request("/api/v1/security-suite/multipath-deliver", {
      method: "POST",
      headers: { ...this._antiReplayHeaders(), "X-Center-Subnet": subnetIp },
      body: JSON.stringify({ port }),
    });
  }

  securitySuiteMultipathReassemble(nowEpochMs, subnetIp = "10.24.1.10") {
    return this.request("/api/v1/security-suite/multipath-reassemble", {
      method: "POST",
      headers: { ...this._antiReplayHeaders(), "X-Center-Subnet": subnetIp },
      body: JSON.stringify({ now_epoch_ms: nowEpochMs, subnet_ip: subnetIp }),
    });
  }

  securitySuiteUnlockB(piece1, piece2, piece3, hwId = "HW-CTR-001", subnetIp = "10.24.1.10") {
    return this.request("/api/v1/security-suite/unlock-b", {
      method: "POST",
      headers: { ...this._antiReplayHeaders(), "X-Center-Subnet": subnetIp },
      body: JSON.stringify({ piece1, piece2, piece3, hw_id: hwId, subnet_ip: subnetIp }),
    });
  }

  securitySuiteDecodeWatermark(text) {
    return this.request("/api/v1/security-suite/watermark/decode", {
      method: "POST",
      body: JSON.stringify({ text }),
    });
  }

  securitySuiteRedTeam(attackId, attackerIp = "185.220.101.4", shardName = "bank_shard_03.enc") {
    return this.request("/api/v1/security-suite/red-team", {
      method: "POST",
      body: JSON.stringify({ attack_id: attackId, attacker_ip: attackerIp, shard_name: shardName }),
    });
  }

  securitySuiteAttackArena(step, mode = "standard", attackerIp = "185.220.101.4") {
    return this.request("/api/v1/security-suite/attack-arena", {
      method: "POST",
      body: JSON.stringify({ step, mode, attacker_ip: attackerIp }),
    });
  }

  securitySuiteShufflePreview(studentA = "STU-001", studentB = "STU-002") {
    return this.request(
      `/api/v1/security-suite/shuffle-preview?student_a=${encodeURIComponent(studentA)}&student_b=${encodeURIComponent(studentB)}`,
      { method: "GET" }
    );
  }

  securitySuiteDestroyQuestionKey() {
    return this.request("/api/v1/security-suite/destroy-question-key", { method: "POST", body: "{}" });
  }

  securitySuiteBlindSubmit(studentId, questionId, selectedOption, correctOption = "A") {
    return this.request("/api/v1/security-suite/blind-submit", {
      method: "POST",
      body: JSON.stringify({
        student_id: studentId,
        question_id: questionId,
        selected_option: selectedOption,
        correct_option: correctOption,
      }),
    });
  }

  securitySuiteGradeOffline() {
    return this.request("/api/v1/security-suite/grade-offline", { method: "POST", body: "{}" });
  }

  securitySuiteVerifyEd25519(tamper = false) {
    return this.request("/api/v1/security-suite/verify-ed25519", {
      method: "POST",
      body: JSON.stringify({ tamper }),
    });
  }

  securitySuiteEcdhHandshake() {
    return this.request("/api/v1/security-suite/ecdh-handshake", { method: "POST", body: "{}" });
  }

  securitySuiteMerkleProof(leafIndex = 16) {
    return this.request("/api/v1/security-suite/merkle-proof", {
      method: "POST",
      body: JSON.stringify({ leaf_index: leafIndex }),
    });
  }

  securitySuiteRunJudgeAudit() {
    return this.request("/api/v1/security-suite/judge-audit", { method: "POST", body: "{}" });
  }

  securitySuiteKillSwitch(active = true) {
    return this.request("/api/v1/security-suite/kill-switch", {
      method: "POST",
      headers: this._antiReplayHeaders(),
      body: JSON.stringify({ active }),
    });
  }

  subscribeSecurityEvents(onEvent) {
    let stopped = false;
    let controller = null;
    const connect = async () => {
      while (!stopped) {
        controller = new AbortController();
        const headers = { Accept: "text/event-stream" };
        if (this.accessToken) headers.Authorization = `Bearer ${this.accessToken}`;
        try {
          const res = await fetch(`${API_BASE}/api/v1/security-suite/events`, {
            method: "GET",
            headers,
            signal: controller.signal,
          });
          if (!res.ok || !res.body) throw new Error(`SSE ${res.status}`);
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const blocks = buffer.split("\n\n");
            buffer = blocks.pop() || "";
            for (const block of blocks) {
              if (!block.trim() || block.startsWith(":")) continue;
              let evName = "message";
              const dataLines = [];
              for (const line of block.split("\n")) {
                if (line.startsWith("event:")) evName = line.slice(6).trim();
                else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
              }
              if (dataLines.length > 0) {
                try {
                  onEvent?.(evName, JSON.parse(dataLines.join("\n")));
                } catch {
                  // ignore
                }
              }
            }
          }
        } catch {
          if (stopped) break;
        }
        if (stopped) break;
        await new Promise((r) => setTimeout(r, 1500));
      }
    };
    connect();
    return () => {
      stopped = true;
      if (controller) controller.abort();
    };
  }
}
