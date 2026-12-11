import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { GhostPaperClient } from "./api/client";
import { AttackArenaScreen } from "./screens/AttackArenaScreen";
import "./styles/design-system.css";

const ARENA_DARK_VARS = {
  "--bg-canvas": "#09090B",
  "--bg-surface": "#111114",
  "--bg-secondary": "#18181B",
  "--bg-hover": "#1F1F24",
  "--bg-elevated": "#1E1E24",
  "--border-subtle": "#27272A",
  "--border-strong": "#3F3F46",
  "--text-primary": "#F4F4F5",
  "--text-secondary": "#A1A1AA",
  "--text-muted": "#71717A",
  "--blue": "#7C3AED",
  "--blue-hover": "#6D28D9",
  "--red": "#EF4444",
};

function AttackArenaApp() {
  const [ready, setReady] = useState(false);
  const [error, setError] = useState("");
  const client = useMemo(() => new GhostPaperClient(() => {}), []);

  useEffect(() => {
    client
      .devAutoLogin()
      .then((res) => {
        client.setTokens(res.access_token, res.refresh_token);
        setReady(true);
      })
      .catch(async () => {
        try {
          const res = await client.login("admin", "admin123");
          client.setTokens(res.access_token, res.refresh_token);
          setReady(true);
        } catch (err) {
          setError(err.message || "Failed to connect to backend crypto engine");
        }
      });
  }, [client]);

  return (
    <div style={{ ...ARENA_DARK_VARS, minHeight: "100vh", background: "#09090B", color: "#F4F4F5", padding: "28px" }}>
      <div style={{ maxWidth: 1360, margin: "0 auto" }}>
        {error ? (
          <div className="error-bar mono">{error}</div>
        ) : !ready ? (
          <div className="panel mono" style={{ color: "#A1A1AA" }}>
            Connecting to backend cryptographic engine...
          </div>
        ) : (
          <AttackArenaScreen client={client} />
        )}
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<AttackArenaApp />);
