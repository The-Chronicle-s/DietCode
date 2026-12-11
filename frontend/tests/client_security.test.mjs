import test from "node:test";
import assert from "node:assert/strict";
import { GhostPaperClient } from "../src/api/client.js";

test("concurrent 401 responses trigger only one single-flight refresh request", async () => {
  let refreshCalls = 0;
  let expiredCalled = false;

  globalThis.fetch = async (url, opts) => {
    if (url.endsWith("/api/v1/auth/refresh")) {
      refreshCalls += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({ access_token: "new_access_tok", refresh_token: "new_refresh_tok" }),
      };
    }
    const auth = opts?.headers?.Authorization;
    if (auth === "Bearer old_access_tok") {
      return { ok: false, status: 401, json: async () => ({ error: "Token expired" }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };

  const client = new GhostPaperClient(() => {
    expiredCalled = true;
  });
  client.setTokens("old_access_tok", "old_refresh_tok");

  const [r1, r2] = await Promise.all([
    client.request("/api/v1/command/overview"),
    client.request("/api/v1/vault/overview"),
  ]);

  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(refreshCalls, 1);
  assert.equal(expiredCalled, false);
  assert.equal(client.accessToken, "new_access_tok");
});
