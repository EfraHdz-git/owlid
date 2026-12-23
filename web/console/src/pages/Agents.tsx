import { useState } from "react";
import { useLoad } from "../App";
import { ago, api } from "../api";
import { Drawer, Empty, ErrorNote, Fields, Pill } from "../ui";

// Autonomous agents registered on gateway machines (owlid agents). The hub
// never holds their keys: it shows them, and it can suspend them.
type AgentRow = {
  gateway_id: string;
  gateway: string;
  id: string;
  owner: string;
  owner_known: boolean;
  process?: string;
  description?: string;
  key_hint?: string;
  tools: string[];
  created: string;
  last_used?: string;
  reported: string;
  status: "active" | "suspended" | "orphan" | "disabled";
  reason?: string;
  suspended_by?: string;
  suspended_at?: string;
};

const reviewAfterDays = 30;

function unused(a: AgentRow): boolean {
  const since = new Date(a.last_used ?? a.created).getTime();
  return Date.now() - since > reviewAfterDays * 86400000;
}

const statusPill: Record<AgentRow["status"], [string, string]> = {
  active: ["allow", "active"],
  suspended: ["deny", "suspended"],
  orphan: ["deny", "no owner on the team"],
  disabled: ["park", "disabled on gateway"],
};

export function AgentsPage() {
  const { data, error, reload } = useLoad<{ agents: AgentRow[]; admin: boolean }>("/api/console/agents", 15000);
  const [sel, setSel] = useState<AgentRow | null>(null);
  const [reason, setReason] = useState("");
  const [armed, setArmed] = useState(false);
  const [err, setErr] = useState<unknown>();
  const rows = data?.agents ?? [];
  const review = rows.filter((a) => a.status === "active" && unused(a)).length;
  const change = async (what: "suspend" | "resume") => {
    if (!sel) return;
    if (what === "suspend" && !armed) { setArmed(true); return; } // two-step, no dialog
    try {
      await api(`/api/console/agents/${encodeURIComponent(sel.gateway_id)}/${encodeURIComponent(sel.id)}/${what}`, { method: "POST", body: JSON.stringify({ reason }) });
      setReason(""); setArmed(false); setSel(null); reload();
    } catch (e) { setErr(e); }
  };
  const open = (a: AgentRow) => { setSel(a); setArmed(false); setReason(""); setErr(undefined); };
  return (
    <>
      <h1>Agents</h1>
      <p className="sub">
        Autonomous agents (workflows, bots, agent frameworks) that act through Owlid's agent API. Each one is registered on the gateway that
        serves it, with the person accountable for it. Keys stay on the gateway; the hub can suspend an agent, never enable one.
      </p>
      <ErrorNote error={error} />
      {!data ? <Empty>Loading...</Empty> : rows.length === 0 ? (
        <Empty>No agents yet. On a gateway machine: owlid agents add invoice-bot --owner maria --process accounts-payable</Empty>
      ) : (
        <>
          {review > 0 && <p className="sub">{review} active {review === 1 ? "agent has" : "agents have"} not been used in {reviewAfterDays} days: review whether {review === 1 ? "it is" : "they are"} still needed.</p>}
          <div className="tablewrap">
            <table>
              <thead><tr><th>Agent</th><th>Owner</th><th>Process</th><th>Gateway</th><th>Status</th><th className="num">Last used</th></tr></thead>
              <tbody>
                {rows.map((a) => {
                  const [tone, label] = statusPill[a.status];
                  return (
                    <tr key={a.gateway_id + "/" + a.id}>
                      <td><button className="link" onClick={() => open(a)}>{a.id}</button></td>
                      <td>{a.owner}</td>
                      <td>{a.process || "-"}</td>
                      <td>{a.gateway}</td>
                      <td><Pill tone={tone}>{label}</Pill>{a.status === "active" && unused(a) && <> <Pill tone="park">review</Pill></>}</td>
                      <td className="num nowrap">{a.last_used ? ago(a.last_used) : "never"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
      <Drawer title={sel?.id ?? "Agent"} open={!!sel} onClose={() => setSel(null)}>
        {sel && (
          <>
            <Fields rows={[
              ["Owner", sel.owner_known ? sel.owner : `${sel.owner} (not a person on the team)`],
              ["Process", sel.process || "-"],
              ["Description", sel.description || "-"],
              ["Gateway", sel.gateway],
              ["Company tools", sel.tools?.length ? <span className="mono">{sel.tools.join(", ")}</span> : "none (granted on the gateway: owlid agents tools)"],
              ["Key", sel.key_hint ? <span className="mono">...{sel.key_hint}</span> : "-"],
              ["Registered", new Date(sel.created).toLocaleString()],
              ["Last used", sel.last_used ? ago(sel.last_used) : "never (since the gateway last started)"],
              ["Reported", ago(sel.reported)],
              ["Status", sel.reason ? `${statusPill[sel.status][1]}: ${sel.reason}` : statusPill[sel.status][1]],
              ...(sel.suspended_by ? [["Suspended by", `${sel.suspended_by}, ${ago(sel.suspended_at ?? "")}`] as [string, React.ReactNode]] : []),
            ]} />
            {sel.status === "suspended" ? (
              <>
                <h2>Suspended</h2>
                <p className="sub">The gateway refuses this agent's key. Lifting the suspension lets it act again under policy.</p>
                {data?.admin ? <button className="primary" onClick={() => change("resume")}>Lift suspension</button> : <p className="sub">Only an admin can lift a suspension.</p>}
              </>
            ) : sel.status === "orphan" ? (
              <p className="sub">Suspended automatically: every agent needs an owner on the team. Add {sel.owner} to the team, or re-register the agent on its gateway with a new owner.</p>
            ) : (
              <>
                <h2>Suspend</h2>
                <p className="sub">The gateway refuses this agent's key within a minute, until an admin lifts the suspension. Its owner and admins can suspend it.</p>
                <div className="toolbar">
                  <input placeholder="Reason (shown to the owner and on the gateway)" value={reason} onChange={(e) => { setReason(e.target.value); setArmed(false); }} aria-label="Reason" />
                  <button className="danger" onClick={() => change("suspend")}>{armed ? "Confirm suspend" : "Suspend agent"}</button>
                </div>
              </>
            )}
            <ErrorNote error={err} />
          </>
        )}
      </Drawer>
    </>
  );
}
