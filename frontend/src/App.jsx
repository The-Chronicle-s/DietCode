import React, { useEffect, useMemo, useState } from "react";
import { GhostPaperClient } from "./api/client";
import { AuditChainDrawer, RedTeamDrawer } from "./components/Drawers";
import { SecurityInspectorView } from "./components/SecurityInspectorDrawer";
import { Layout, PORTALS, SCREENS } from "./components/Layout";
import { LoginView } from "./components/LoginView";
import { AiMonitorScreen } from "./screens/AiMonitorScreen";
import { CentrePortalScreen } from "./screens/CentrePortalScreen";
import { GhostCommandScreen } from "./screens/GhostCommandScreen";
import { PaperTrackerScreen } from "./screens/PaperTrackerScreen";
import { PaperVaultScreen } from "./screens/PaperVaultScreen";
import { StudentPortalScreen } from "./screens/StudentPortalScreen";
import { TrusteeControlScreen } from "./screens/TrusteeControlScreen";

function portalFromPathname(pathname) {
  const match = PORTALS.find((p) => pathname.startsWith(p.path));
  return match ? match.id : "central";
}

export function App() {
  const [user, setUser] = useState(null);
  const [health, setHealth] = useState(null);
  const [activePortal, setActivePortal] = useState(() => portalFromPathname(window.location.pathname));
  const [activeScreen, setActiveScreen] = useState("command");
  const [studentCentreId, setStudentCentreId] = useState("CTR-001");
  const [studentVariant, setStudentVariant] = useState("A");
  const [redTeamOpen, setRedTeamOpen] = useState(false);
  const [auditOpen, setAuditOpen] = useState(false);
  const [sessionNotice, setSessionNotice] = useState("");

  const client = useMemo(
    () =>
      new GhostPaperClient(() => {
        setUser(null);
        setSessionNotice("Session expired or revoked. Please re-authenticate.");
      }),
    []
  );

  useEffect(() => {
    const onPop = () => setActivePortal(portalFromPathname(window.location.pathname));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  function selectPortal(portalId) {
    setActivePortal(portalId);
    const target = PORTALS.find((p) => p.id === portalId)?.path || "/central";
    if (window.location.pathname !== target) {
      window.history.pushState({}, "", target);
    }
  }

  useEffect(() => {
    client
      .health()
      .then(async (h) => {
        setHealth(h);
        if (h?.dev_auto_login) {
          try {
            const res = await client.devAutoLogin();
            client.setTokens(res.access_token, res.refresh_token);
            const me = await client.me();
            setUser(me);
          } catch {
            // fall back to LoginView if auto-login fails
          }
        }
      })
      .catch(() => setHealth({ status: "offline" }));
  }, [client]);

  async function handleLogin(username, password, mfaCode) {
    setSessionNotice("");
    const res = await client.login(username, password, mfaCode);
    client.setTokens(res.access_token, res.refresh_token);
    const me = await client.me();
    setUser(me);
    const firstAllowed = SCREENS.find((s) => s.roles.includes(me.role));
    setActiveScreen(firstAllowed ? firstAllowed.id : "vault");
  }

  async function handleLogout() {
    try {
      await client.logout();
    } catch {
      // ignore if already expired
    }
    client.clearTokens();
    setUser(null);
  }

  if (!user) {
    return <LoginView onLogin={handleLogin} health={health} sessionNotice={sessionNotice} />;
  }

  return (
    <Layout
      user={user}
      health={health}
      activePortal={activePortal}
      onSelectPortal={selectPortal}
      activeScreen={activeScreen}
      onNavigate={setActiveScreen}
      onOpenRedTeam={() => setRedTeamOpen(true)}
      onOpenAudit={() => setAuditOpen(true)}
      onLogout={handleLogout}
    >
      {activePortal === "central" && activeScreen === "command" && <GhostCommandScreen client={client} />}
      {activePortal === "central" && activeScreen === "paper_tracker" && <PaperTrackerScreen client={client} />}
      {activePortal === "central" && activeScreen === "vault" && (
        <PaperVaultScreen
          client={client}
          user={user}
          onOpenCentre={() => selectPortal("centre")}
          onOpenTrustees={() => setActiveScreen("trustees")}
        />
      )}
      {activePortal === "central" && activeScreen === "trustees" && <TrusteeControlScreen client={client} user={user} />}
      {activePortal === "central" && activeScreen === "security_inspector" && <SecurityInspectorView client={client} user={user} />}
      {activePortal === "central" && activeScreen === "ai_monitor" && <AiMonitorScreen client={client} />}

      {activePortal === "centre" && (
        <CentrePortalScreen
          client={client}
          onOpenStudent={(cid, varHint = "A") => {
            setStudentCentreId(cid);
            setStudentVariant(varHint);
            selectPortal("student");
          }}
        />
      )}

      {activePortal === "student" && <StudentPortalScreen client={client} initialCentreId={studentCentreId} initialVariant={studentVariant} />}

      <RedTeamDrawer open={redTeamOpen} onClose={() => setRedTeamOpen(false)} client={client} />
      <AuditChainDrawer open={auditOpen} onClose={() => setAuditOpen(false)} client={client} />
    </Layout>
  );
}
