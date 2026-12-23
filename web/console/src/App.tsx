import { useCallback, useEffect, useState } from "react";
import { api, post, type Overview } from "./api";
import { Icon } from "./ui";
import { OverviewPage } from "./pages/Overview";
import { RequestsPage } from "./pages/Requests";
import { AgentsPage } from "./pages/Agents";
import { DevicesPage } from "./pages/Devices";
import { TeamPage } from "./pages/Team";
import { PolicyPage } from "./pages/Policy";
import { NotificationsPage } from "./pages/Notifications";
import { ToolsPage } from "./pages/Tools";
import { DocsPage } from "./pages/Docs";
import { KnowledgePage } from "./pages/Knowledge";
import { SecurityPage } from "./pages/Security";
import { ReportsPage } from "./pages/Reports";
import { UsagePage } from "./pages/Usage";

// Pages, grouped in the side navigation like a cloud console.
const pages = [
  { id: "overview", label: "Overview", group: "", el: () => <OverviewPage /> },
  { id: "requests", label: "Requests", group: "Operate", el: () => <RequestsPage /> },
  { id: "security", label: "Security", group: "Operate", el: () => <SecurityPage /> },
  { id: "reports", label: "Reports", group: "Operate", el: () => <ReportsPage /> },
  { id: "usage", label: "Token usage", group: "Operate", el: () => <UsagePage /> },
  { id: "team", label: "Team", group: "People and devices", el: () => <TeamPage /> },
  { id: "devices", label: "Devices", group: "People and devices", el: () => <DevicesPage /> },
  { id: "agents", label: "Agents", group: "People and devices", el: () => <AgentsPage /> },
  { id: "tools", label: "Tools", group: "Tools and knowledge", el: () => <ToolsPage /> },
  { id: "docs", label: "Docs", group: "Tools and knowledge", el: () => <DocsPage /> },
  { id: "knowledge", label: "Knowledge", group: "Tools and knowledge", el: () => <KnowledgePage /> },
  { id: "policy", label: "Policy", group: "Settings", el: () => <PolicyPage /> },
  { id: "notifications", label: "Notifications", group: "Settings", el: () => <NotificationsPage /> },
] as const;

function current(): string {
  const id = location.pathname.replace(/^\/console\/?/, "").split("/")[0];
  return pages.some((p) => p.id === id) ? id : "overview";
}

// useLoad fetches path, refreshing every `every` ms (0: once).
export function useLoad<T>(path: string, every = 0): { data?: T; error?: unknown; reload: () => void } {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<unknown>();
  const reload = useCallback(() => {
    api<T>(path).then((d) => { setData(d); setError(undefined); }, setError);
  }, [path]);
  useEffect(() => {
    reload();
    if (!every) return;
    const t = setInterval(reload, every);
    return () => clearInterval(t);
  }, [reload, every]);
  return { data, error, reload };
}

export function App() {
  const [page, setPage] = useState(current);
  const { data: me } = useLoad<Overview>("/api/console/overview");
  useEffect(() => {
    const onPop = () => setPage(current());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const go = (id: string) => {
    history.pushState(null, "", "/console/" + (id === "overview" ? "" : id));
    window.dispatchEvent(new PopStateEvent("popstate")); // pages with sub-paths (docs, knowledge) re-read the URL
    setPage(id);
  };
  const active = pages.find((p) => p.id === page) ?? pages[0];
  useEffect(() => { // on phones the nav scrolls sideways: keep the current page in view
    document.querySelector(".side .nav.on")?.scrollIntoView({ block: "nearest", inline: "center" });
  }, [page]);
  const visible = pages.filter((p) => p.id !== "security" || me?.me.role === "admin" || me?.me.groups?.includes("security"));
  const groups = [...new Set(visible.map((p) => p.group))];
  return (
    <div className="shell">
      <header className="topbar">
        <a className="brand" href="/console/"><img src="/assets/logo-on-dark.svg" alt="owlid" /><span className="product">console</span></a>
        <span className="spacer" />
        <a href="/"><Icon name="external" size={14} /> Approvals inbox</a>
        {me && <span className="who">{me.me.display} ({me.me.role})</span>}
        <button className="signout" onClick={() => post("/api/logout", {}).catch(() => {}).finally(() => location.replace("/login?next=/console/"))}>Sign out</button>
      </header>
      <nav className="side" aria-label="Sections">
        {groups.map((g) => (
          <div key={g || "home"}>
            {g && <div className="side-group">{g}</div>}
            {visible.filter((p) => p.group === g).map((p) => (
              <button key={p.id} className={`nav ${p.id === page ? "on" : ""}`} style={g ? undefined : { paddingLeft: 24 }}
                aria-current={p.id === page ? "page" : undefined} onClick={() => go(p.id)}>{p.label}</button>
            ))}
          </div>
        ))}
        <div className="side-foot">Supervision for AI coding agents</div>
      </nav>
      <main>
        <div className="crumbs">
          <a href="/console/" onClick={(e) => { e.preventDefault(); go("overview"); }}>Owlid</a>
          {active.group && <><span className="sep">&gt;</span>{active.group}</>}
          <span className="sep">&gt;</span><span>{active.label}</span>
        </div>
        {active.el()}
      </main>
    </div>
  );
}
