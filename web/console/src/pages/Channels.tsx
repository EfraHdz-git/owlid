import { useState } from "react";
import { useLoad } from "../App";
import { ago, api, post } from "../api";
import { Drawer, Empty, ErrorNote, Pill } from "../ui";

interface Channel {
  id: string; kind: "teams" | "slack"; name: string; host: string;
  requests: string; findings: string; containment: boolean; weekly: boolean;
  last_at?: number; last_error?: string;
}

const kinds = { teams: "Microsoft Teams", slack: "Slack" };
const levels = ["", "low", "medium", "high", "critical"];
const levelLabel = (l: string, what: string) => (l ? `${what} ${l} and above` : "");

function sends(c: Channel): string {
  return [levelLabel(c.requests, "requests"), levelLabel(c.findings, "findings"), c.containment && "kill switches", c.weekly && "weekly report"]
    .filter(Boolean).join(", ") || "nothing yet";
}

const blank: Channel = { id: "", kind: "teams", name: "", host: "", requests: "high", findings: "medium", containment: true, weekly: false };

// ChatChannels posts Owlid's events to Teams or Slack channels. Admins only;
// the webhook URL is write-only (only its host is shown once saved).
export function ChatChannels() {
  const { data, error, reload } = useLoad<Channel[]>("/api/console/channels", 30000);
  const [sel, setSel] = useState<Channel | null>(null);
  const [url, setUrl] = useState("");
  const [err, setErr] = useState<unknown>();
  const [note, setNote] = useState("");
  const open = (c: Channel) => { setSel({ ...c }); setUrl(""); setErr(undefined); setNote(""); };
  const save = async () => {
    if (!sel) return;
    try {
      const saved = await post<Channel>("/api/console/channels", { ...sel, url: url.trim() || undefined });
      setSel(saved); setUrl(""); setErr(undefined); setNote("Saved."); reload();
    } catch (e) { setErr(e); }
  };
  const test = async () => {
    if (!sel?.id) return;
    try { await post(`/api/console/channels/${sel.id}/test`, {}); setErr(undefined); setNote("Test message delivered. Check the channel."); reload(); }
    catch (e) { setErr(e); reload(); }
  };
  const remove = async () => {
    if (!sel?.id) return;
    try { await api(`/api/console/channels/${sel.id}`, { method: "DELETE" }); setSel(null); reload(); } catch (e) { setErr(e); }
  };
  return (
    <>
      <h2>Chat channels</h2>
      <p className="sub">Post requests, security findings and kill switches to a Microsoft Teams or Slack channel. Cards link back here; people still decide in Owlid, and high risk always needs a passkey.</p>
      <div className="toolbar"><button className="primary" onClick={() => open(blank)}>Add a channel</button></div>
      <ErrorNote error={error} />
      {!data ? null : data.length === 0 ? <Empty>No chat channels yet.</Empty> : (
        <div className="tablewrap">
          <table>
            <thead><tr><th>Channel</th><th>Product</th><th>Sends</th><th className="num">Last delivery</th></tr></thead>
            <tbody>
              {data.map((c) => (
                <tr key={c.id}>
                  <td><a href="#" onClick={(e) => { e.preventDefault(); open(c); }}><strong>{c.name}</strong></a><div className="count">{c.host}</div></td>
                  <td>{kinds[c.kind]}</td>
                  <td>{sends(c)}</td>
                  <td className="num">{!c.last_at ? <span className="count">not yet</span>
                    : c.last_error ? <Pill tone="deny">failed {ago(new Date(c.last_at * 1000).toISOString())}</Pill>
                    : <Pill tone="allow">ok {ago(new Date(c.last_at * 1000).toISOString())}</Pill>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Drawer title={sel?.id ? sel.name : "Add a chat channel"} open={!!sel} onClose={() => setSel(null)}>
        {sel && (
          <div className="form">
            <label>Product<select value={sel.kind} onChange={(e) => setSel({ ...sel, kind: e.target.value as Channel["kind"] })}>
              <option value="teams">Microsoft Teams</option><option value="slack">Slack</option></select></label>
            <label>Name<input value={sel.name} maxLength={80} placeholder="#security" onChange={(e) => setSel({ ...sel, name: e.target.value })} /></label>
            <label>Webhook URL{sel.id ? ` (saved for ${sel.host}; paste a new one to replace it)` : ""}
              <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder={sel.kind === "teams" ? "https://...logic.azure.com/workflows/..." : "https://hooks.slack.com/services/..."} /></label>
            <p className="count" style={{ margin: 0 }}>{sel.kind === "teams"
              ? "In the Teams channel: ... > Workflows > \"Post to a channel when a webhook request is received\". Copy the URL it gives you."
              : "In Slack: create an app with Incoming Webhooks turned on, add it to the channel, and copy the webhook URL."}</p>
            <label>Approval requests<select value={sel.requests} onChange={(e) => setSel({ ...sel, requests: e.target.value })}>
              {levels.map((l) => <option key={l} value={l}>{l ? `${l} risk and above` : "none"}</option>)}</select></label>
            <label>Security findings<select value={sel.findings} onChange={(e) => setSel({ ...sel, findings: e.target.value })}>
              {levels.map((l) => <option key={l} value={l}>{l ? `${l} severity and above` : "none"}</option>)}</select></label>
            <label className="check"><input type="checkbox" checked={sel.containment} onChange={(e) => setSel({ ...sel, containment: e.target.checked })} /> Kill switches (agents stopped and resumed)</label>
            <label className="check"><input type="checkbox" checked={sel.weekly} onChange={(e) => setSel({ ...sel, weekly: e.target.checked })} /> Weekly report</label>
            {sel.last_error && <p className="err" style={{ margin: 0 }}>Last delivery failed: {sel.last_error}</p>}
            <div className="toolbar" style={{ margin: 0 }}>
              <button className="primary" disabled={!sel.name.trim() || (!sel.id && !url.trim())} onClick={save}>Save</button>
              {sel.id && <button onClick={test}>Send a test</button>}
              {sel.id && <button className="danger" onClick={remove}>Remove</button>}
            </div>
            {note && <p className="ok" style={{ margin: 0 }}>{note}</p>}
            <ErrorNote error={err} />
          </div>
        )}
      </Drawer>
    </>
  );
}
