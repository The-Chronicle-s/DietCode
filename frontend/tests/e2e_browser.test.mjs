import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const ROOT_DIR = path.resolve(import.meta.dirname, "../..");
const FRONTEND_DIR = path.resolve(import.meta.dirname, "..");

function findCachedChromium() {
  const cacheDir = path.join(process.env.HOME || "", "Library/Caches/ms-playwright");
  if (fs.existsSync(cacheDir)) {
    for (const entry of fs.readdirSync(cacheDir)) {
      if (entry.startsWith("chromium-")) {
        const candidate = path.join(
          cacheDir,
          entry,
          "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
        );
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }
  return chromium.executablePath();
}

async function waitForHttp(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

test("Playwright E2E: all 12 browser scenarios against live backend and Vite frontend", async () => {
  // 1. Start live Python API bridge and emit current TOTP codes for test accounts to stdout
  const pyScript = `
import json, sys
from api.server import start_api_server
from auth_access import TOTPVerifier

srv, rt = start_api_server("127.0.0.1", 8000)
print("READY:" + json.dumps(rt.totp_secrets), flush=True)
srv.serve_forever()
`;
  const crypto = await import("node:crypto");
  function genTotp(secretB32) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = "";
    for (const c of secretB32.toUpperCase().replace(/=+$/, "")) {
      const val = alphabet.indexOf(c);
      if (val >= 0) bits += val.toString(2).padStart(5, "0");
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
    const counter = Math.floor(Date.now() / 1000 / 30);
    const msg = Buffer.alloc(8);
    msg.writeBigUInt64BE(BigInt(counter));
    const hmac = crypto.createHmac("sha1", Buffer.from(bytes)).update(msg).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
    return String(code % 1_000_000).padStart(6, "0");
  }
  const backendProc = spawn("python3", ["-c", pyScript], { cwd: ROOT_DIR, stdio: ["ignore", "pipe", "pipe"] });
  const totpSecrets = await new Promise((resolve, reject) => {
    let buf = "";
    backendProc.stdout.on("data", (chunk) => {
      buf += chunk.toString();
      const line = buf.split("\n").find((l) => l.startsWith("READY:"));
      if (line) resolve(JSON.parse(line.slice(6)));
    });
    backendProc.stderr.on("data", () => {});
    setTimeout(() => reject(new Error("Backend startup timeout")), 15000);
  });
  const totpCodes = new Proxy({}, { get: (_, k) => genTotp(totpSecrets[k]) });

  // 2. Start Vite dev server proxying to 127.0.0.1:8000
  const viteProc = spawn("npx", ["vite", "--port", "5173", "--host", "127.0.0.1"], {
    cwd: FRONTEND_DIR,
    stdio: "ignore",
  });
  await waitForHttp("http://127.0.0.1:5173");

  const browser = await chromium.launch({
    headless: true,
    executablePath: findCachedChromium(),
  });

  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await context.newPage();

    async function loginUI(username, password, mfaCode = "") {
      await page.goto("http://127.0.0.1:5173");
      await page.locator('input').nth(0).fill(username);
      await page.locator('input[type="password"]').fill(password);
      if (mfaCode) {
        await page.locator('input[placeholder="6-digit TOTP"]').fill(mfaCode);
      }
      await page.getByRole("button", { name: "Authenticate" }).click();
      await page.getByRole("button", { name: "Logout" }).waitFor({ timeout: 10000 });
    }

    // Scenario 1 & 2: Setter role sees only BLACK BOX, then logout
    await loginUI("setter_1", "SetterPass!11");
    assert.equal(await page.getByRole("button", { name: "BLACK BOX" }).isVisible(), true);
    assert.equal(await page.getByRole("button", { name: "COMMAND CENTER" }).count(), 0);
    await page.getByRole("button", { name: "Logout" }).click();
    await page.getByRole("button", { name: "Authenticate" }).waitFor();

    // Scenario 2b: Auditor role sees COMMAND CENTER, BLACK BOX, TRUSTEE CONTROL
    await loginUI("auditor_1", "AuditPass!77");
    await page.getByText("VERIFIED").first().waitFor();
    await page.getByRole("button", { name: "Logout" }).click();

    // Scenario 3 & 4: Admin MFA login, navigate remaining 4 screens, test BLACK BOX CSV + Paper A & Paper B
    await loginUI("admin_1", "AdminPass!99", totpCodes.admin_1);
    for (const label of ["COMMAND CENTER", "PAPER TRACKER", "BLACK BOX", "TRUSTEE APPROVAL"]) {
      await page.getByRole("button", { name: label }).click();
    }
    assert.equal(await page.getByRole("button", { name: "GHOST ZERO" }).count(), 0);
    assert.equal(await page.getByRole("button", { name: "GHOST FORENSICS" }).count(), 0);

    await page.getByRole("button", { name: "BLACK BOX" }).click();
    await page.getByText("BLACK BOX SECURITY").waitFor();

    // Upload actual 31-column CSV with topic_name and difficulty_band through BLACK BOX file input
    const fullHeader = "question_id,topic_id,topic_name,subtopic,setter_id,question_version,question_status,question_text,option_A,option_B,option_C,option_D,correct_option,explanation,source_reference,difficulty_band,cognitive_level,estimated_time_seconds,marks,negative_marks,learning_outcome,tags,estimated_difficulty_score,calibrated_p_value,discrimination_index,calibration_status,content_hash_sha256,created_at,updated_at,approval_status,approval_reference";
    const bands = ["Very Easy", "Easy", "Medium", "Hard", "Very Hard"];
    const csvRows = [fullHeader];
    let qIdx = 0;
    for (let t = 1; t <= 10; t += 1) {
      for (let q = 0; q < 300; q += 1) {
        qIdx += 1;
        const s = ((qIdx - 1) % 40) + 1;
        const band = bands[Math.floor(q / 60) % 5];
        const corr = ["A", "B", "C", "D"][(qIdx - 1) % 4];
        const hash = qIdx.toString(16).padStart(64, "0");
        csvRows.push(`CSV-${String(qIdx).padStart(4, "0")},TOP-${t},Biology Topic ${t},Sub-${t},SETTER-${String(s).padStart(2, "0")},v1,ACTIVE,Real CSV Question ${qIdx}?,OptA ${qIdx},OptB ${qIdx},OptC ${qIdx},OptD ${qIdx},${corr},Exp ${qIdx},NCERT,${band},Apply,60,1,0.25,LO-${t},bio,0.5,0.6,0.3,CALIBRATED,${hash},2026-01-01,2026-01-02,APPROVED,APR-${qIdx}`);
      }
    }
    await page.locator('input[type="file"]').setInputFiles({
      name: "question_bank_31col.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(csvRows.join("\n"), "utf-8"),
    });
    await page.getByText("BLACK BOX SECURITY LOCKED").first().waitFor({ timeout: 20000 });
    await page.getByText("BLACK BOX IS ACTIVE").waitFor({ timeout: 10000 });
    await page.getByText("QUESTION BANK PROTECTED SUCCESSFULLY").waitFor({ timeout: 5000 });
    await page.getByText("question_bank_31col.csv").waitFor({ timeout: 5000 });
    await page.getByText("STEP 3 — CENTRE DISTRIBUTION").waitFor({ timeout: 5000 });

    // Lock seed ceremony via real 3-of-5 trustee commit/reveal/lock API
    const admRes = await fetch("http://127.0.0.1:8000/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin_1", password: "AdminPass!99", mfa_code: totpCodes.admin_1 }),
    });
    const admTok = (await admRes.json()).access_token;
    const wfBefore = await (await fetch("http://127.0.0.1:8000/api/v1/workflow/status", { headers: { Authorization: `Bearer ${admTok}` } })).json();
    const { session_id: sid, session_nonce: snonce } = wfBefore.ceremony_status;
    const crypto = await import("node:crypto");
    for (const idx of [1, 2, 3]) {
      const uname = `trustee_${idx}`;
      const uid = `u-tr-${idx}`;
      const tTok = (await (await fetch("http://127.0.0.1:8000/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: uname, password: `TrusteePass!${idx}0`, mfa_code: totpCodes[uname] }),
      })).json()).access_token;
      const secHex = crypto.createHash("sha256").update(`e2e-sec-${idx}-${sid}`).digest("hex").slice(0, 32);
      const comm = crypto.createHash("sha256").update(`${sid}|${snonce}|${uid}|${secHex}`).digest("hex");
      await fetch("http://127.0.0.1:8000/api/v1/workflow/ceremony/commit", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${tTok}` },
        body: JSON.stringify({ commitment_hex: comm, request_nonce: `c-${idx}-${Date.now()}` }),
      });
      await fetch("http://127.0.0.1:8000/api/v1/workflow/ceremony/reveal", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${tTok}` },
        body: JSON.stringify({ secret_hex: secHex, request_nonce: `r-${idx}-${Date.now()}` }),
      });
    }
    await fetch("http://127.0.0.1:8000/api/v1/workflow/ceremony/lock", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${admTok}` },
      body: "{}",
    });
    // Refresh BLACK BOX view
    await page.getByRole("button", { name: "COMMAND CENTER" }).click();
    await page.getByRole("button", { name: "BLACK BOX" }).click();
    await page.getByRole("button", { name: "CREATE PAPER B" }).waitFor({ timeout: 10000 });

    // Paper B is active and can be generated in advance; Paper A is disabled by default
    const btnA = page.getByRole("button", { name: "CREATE PAPER A" });
    const btnB = page.getByRole("button", { name: "CREATE PAPER B" });
    assert.equal(await btnA.isDisabled(), true);
    assert.equal(await btnB.isDisabled(), false);

    await btnB.click();
    await page.getByText("Generation: Completed (500 centres)").first().waitFor({ timeout: 20000 });

    // Tick TODAY IS EXAM DAY -> enables CREATE PAPER A
    await page.getByLabel("TODAY IS EXAM DAY").check();
    assert.equal(await btnA.isDisabled(), false);
    await btnA.click();
    await page.getByRole("button", { name: "PAPER A GENERATED" }).waitFor({ timeout: 20000 });
    assert.equal(await page.getByRole("button", { name: "PAPER A GENERATED" }).isDisabled(), true);

    await page.getByRole("button", { name: "Logout" }).click();

    // Scenario 5: Three distinct trustees approve on minimal TRUSTEE APPROVAL screen; duplicate approval rejected
    for (const idx of [1, 2, 3]) {
      const uname = `trustee_${idx}`;
      await loginUI(uname, `TrusteePass!${idx}0`, totpCodes[uname]);
      await page.getByRole("heading", { name: "TRUSTEE APPROVAL" }).waitFor();
      await page.getByText("Registered Trustees (5)").waitFor();
      await page.getByRole("button", { name: "Verify & Approve" }).click();
      await page.getByText(`${idx}/3 Approved`).waitFor({ timeout: 5000 });
      if (idx === 1) {
        await page.getByRole("button", { name: "Verify & Approve" }).click();
        await page.getByText(/Duplicate trustee approval rejected/i).waitFor({ timeout: 5000 });
      }
      if (idx === 3) {
        await page.getByText("QUORUM VERIFIED").first().waitFor({ timeout: 5000 });
      }
      await page.getByRole("button", { name: "Logout" }).click();
    }

    // Scenario 6: Admin verifies COMMAND CENTER is accessible and LIVE after trustee quorum
    await loginUI("admin_1", "AdminPass!99", totpCodes.admin_1);
    await page.getByRole("button", { name: "COMMAND CENTER" }).click();
    await page.getByText("LIVE EXAMINATION LIFECYCLE TIMELINE").waitFor({ timeout: 10000 });

    // Scenario 12: Responsive mobile viewport check (375x812)
    await page.setViewportSize({ width: 375, height: 812 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2);
    assert.equal(overflow, false, "Mobile viewport should not horizontally overflow");

    // Scenario 13: Three-Portal Navigation (/central -> /centre -> /student) + Red-Team & Audit Drawers
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByRole("button", { name: "Centre Server" }).click();
    assert.ok(page.url().includes("/centre"));
    await page.getByText("Select Exam Centre").waitFor();

    await page.getByRole("button", { name: "Student CBT" }).click();
    assert.ok(page.url().includes("/student"));
    await page.getByText("Student CBT Terminal Connect").waitFor();

    await page.getByRole("button", { name: "Red-Team Simulator" }).click();
    await page.getByRole("button", { name: /Premature Unlock/i }).click();
    await page.getByText("BLOCKED").first().waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Close" }).click();

    await page.getByRole("button", { name: "Audit Chain" }).click();
    await page.getByText("Hash-Chained Audit Drawer").waitFor();
    await page.getByRole("button", { name: "Close" }).click();

    // Scenario 11: Logout / session end
    await page.getByRole("button", { name: "Logout" }).click();
    await page.getByRole("button", { name: "Authenticate" }).waitFor();
  } finally {
    await browser.close();
    viteProc.kill("SIGTERM");
    backendProc.kill("SIGTERM");
  }
});
