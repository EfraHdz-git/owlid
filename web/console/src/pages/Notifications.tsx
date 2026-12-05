import { useEffect, useState } from "react";
import { useLoad } from "../App";
import { post, type Notifications, type Overview } from "../api";
import { ChatChannels } from "./Channels";
import { Empty, ErrorNote, Icon, Pill } from "../ui";
import { Exports } from "./Exports";

type Channel = "whatsapp" | "claude" | "events";
const channels: { id: Channel; name: string; what: string }[] = [
  { id: "whatsapp", name: "WhatsApp", what: "A message to each approver's phone. Low and medium risk come with Approve and Deny buttons; high and critical with a passkey review link." },
  { id: "claude", name: "Claude", what: "Each approver's own Claude routine explains the request and pushes a summary with the decision link to their phone. People connect it below." },
  { id: "events", name: "ChatGPT and other assistants", what: "MCP Events: an approver's AI assistant subscribes through the Owlid connector and is told the moment a request arrives." },
];
const risks = ["low", "medium", "high", "critical"];
const intervals: [number, string][] = [[15, "15 minutes"], [30, "30 minutes"], [60, "hour"], [120, "2 hours"], [240, "4 hours"], [480, "8 hours"]];

function Switch({ on, disabled, onChange, label }: { on: boolean; disabled?: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button role="switch" aria-checked={on} aria-label={label} className={`switch ${on ? "on" : ""}`} disabled={disabled} onClick={() => onChange(!on)}>
      <span />
    </button>
  );
}

function Secret({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <p style={{ marginTop: 0 }}>Signing secret. Copy it now: it is not shown again. Verify each delivery with it (Standard Webhooks: webhook-id, webhook-timestamp, webhook-signature).</p>
      <p className="mono">{value}</p>
      <button onClick={() => navigator.clipboard.writeText(value).then(() => setCopied(true))}><Icon name="copy" size={15} /> {copied ? "Copied" : "Copy secret"}</button>
    </div>
  );
}

function ClaudeSetup({ me, connected, reload }: { me: string; connected: boolean; reload: () => void }) {
  const [routine, setRoutine] = useState("");
  const [token, setToken] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<unknown>();
  const [busy, setBusy] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);
  const call = async (body: object, working: string, done: string) => {
    setBusy(working); setNote(""); setErr(undefined);
    try { await post(`/api/console/people/${me}/claude`, body); setNote(done); setToken(""); setConfirmRemove(false); reload(); }
    catch (e) { setErr(e); }
    finally { setBusy(""); }
  };
  const bad = routine && !routine.trim().startsWith("trig_") ? "The routine id starts with trig_."
    : token && !token.trim().startsWith("sk-ant-") ? "The token starts with sk-ant-." : "";
  return (
    <div className="card">
      {connected ? (
        <div className="banner">
          <span><Pill tone="allow">connected</Pill> Requests you can decide fire your routine.</span>
          <span className="toolbar" style={{ margin: 0 }}>
            <button disabled={!!busy} onClick={() => call({ test: true }, "Sending a test...", "Test sent: Claude should notify you in a minute.")}>Send a test</button>
            {confirmRemove
              ? <><button className="danger" disabled={!!busy} onClick={() => call({ clear: true }, "Removing...", "Removed.")}>Yes, remove</button><button onClick={() => setConfirmRemove(false)}>Keep</button></>
              : <button className="danger" onClick={() => setConfirmRemove(true)}>Remove</button>}
          </span>
        </div>
      ) : (
        <div className="form">
          <p style={{ margin: 0 }}>
            In claude.ai/code/routines create a routine with the Owlid connector and an <strong>API trigger</strong>, and turn on the push notification when it finishes.
            Its instructions: explain the Owlid request in the text it receives, in one line, and end with the decision link. Then paste its id and token here.
          </p>
          <label>Routine id<input value={routine} onChange={(e) => setRoutine(e.target.value)} placeholder="trig_..." /></label>
          <label>Token<input type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder="sk-ant-..." /></label>
          {bad && <p className="err" style={{ margin: 0 }}>{bad}</p>}
          <button className="primary" disabled={!routine || !token || !!bad || !!busy} onClick={() => call({ routine, token }, "Connecting...", "Connected. Send a test to check it.")}>Connect Claude</button>
        </div>
      )}
      {busy && <p className="count">{busy}</p>}
      {note && <p className="ok">{note}</p>}
      <ErrorNote error={err} />
    </div>
  );
}

export function NotificationsPage() {
  const { data, error, reload } = useLoad<Notifications>("/api/console/notifications");
  const { data: o } = useLoad<Overview>("/api/console/overview");
  const isAdmin = o?.me.role === "admin";
  const [hook, setHook] = useState({ url: "", min_risk: "low" });
  const [secret, setSecret] = useState("");
  const [test, setTest] = useState("");
  const [err, setErr] = useState<unknown>();
  useEffect(() => { if (data) setHook({ url: data.webhook.url, min_risk: data.webhook.min_risk || "low" }); }, [data]);

  const save = async (patch: Partial<Notifications>, rotate = false) => {
    if (!data) return;
    const next = { whatsapp: data.whatsapp, claude: data.claude, events: data.events, webhook: data.webhook, reminders: data.reminders, fallback: data.fallback, ...patch };
    try {
      const r = await post<{ secret: string }>("/api/console/notifications", { ...next, rotate_secret: rotate });
      if (r.secret) setSecret(r.secret);
      setErr(undefined); reload();
    } catch (e) { setErr(e); }
  };
  const sendTest = async () => {
    setTest("Sending...");
    try {
      const r = await post<{ ok: boolean; status: number; error?: string }>("/api/console/notifications/test", {});
      setTest(r.ok ? `Delivered (HTTP ${r.status}).` : `Not delivered: ${r.error ?? "HTTP " + r.status}.`);
    } catch (e) { setTest(""); setErr(e); }
  };

  if (!data) return <><h1>Notifications</h1><ErrorNote error={error} /><Empty>Loading...</Empty></>;
  const dirty = hook.url.trim() !== data.webhook.url || hook.min_risk !== (data.webhook.min_risk || "low");
  const mine = data.people.find((p) => p.name === o?.me.name);
  const off = channels.every((c) => !data[c.id]) && !data.webhook.enabled;
  return (
    <>
      <h1>Notifications</h1>
      <p className="sub">How approvers hear that a request is waiting. Pick any combination{isAdmin ? "" : " (an admin changes these)"}. Deciding works the same either way: passkey, WhatsApp buttons, or an assistant with a code.</p>
      {off && <div className="card" style={{ marginBottom: 14 }}><span className="err">Every channel is off: approvers only see requests when they open Owlid.</span></div>}

      <div className="tablewrap">
        <table>
          <tbody>
            {channels.map((c) => (
              <tr key={c.id}>
                <td><strong>{c.name}</strong><div className="count">{c.what}</div>
                  {c.id === "whatsapp" && !data.available.whatsapp && <div className="err">WhatsApp is not configured on this hub (hub.yaml).</div>}
                </td>
                <td className="num"><Switch label={c.name} on={data[c.id] && (c.id !== "whatsapp" || data.available.whatsapp)} disabled={!isAdmin || (c.id === "whatsapp" && !data.available.whatsapp)} onChange={(v) => save({ [c.id]: v } as Partial<Notifications>)} /></td>
              </tr>
            ))}
            <tr>
              <td><strong>Company webhook</strong><div className="count">Every request, once, signed, to your own system: Slack or Teams workflows, PagerDuty, a SIEM.</div></td>
              <td className="num"><Switch label="Company webhook" on={data.webhook.enabled} disabled={!isAdmin || !data.webhook.url}
                onChange={(v) => save({ webhook: { ...data.webhook, enabled: v } })} /></td>
            </tr>
          </tbody>
        </table>
      </div>
      {isAdmin && (
        <div className="card form" style={{ marginTop: 14 }}>
          <label>Webhook URL (https)<input value={hook.url} onChange={(e) => setHook({ ...hook, url: e.target.value })} placeholder="https://hooks.example.com/owlid" /></label>
          <label>Only requests at or above<select value={hook.min_risk} onChange={(e) => setHook({ ...hook, min_risk: e.target.value })}>{risks.map((r) => <option key={r}>{r}</option>)}</select></label>
          <div className="toolbar" style={{ margin: 0 }}>
            <button className="primary" disabled={!hook.url || !dirty} onClick={() => save({ webhook: { ...data.webhook, ...hook } })}>Save webhook</button>
            {data.has_secret && <button disabled={dirty} title={dirty ? "Save the webhook first" : undefined} onClick={sendTest}>Send a test</button>}
            {data.has_secret && <button disabled={dirty} onClick={() => save({ webhook: { ...data.webhook, ...hook } }, true)}>New secret</button>}
            {data.webhook.url && <button className="danger" onClick={() => { setSecret(""); setTest(""); save({ webhook: { enabled: false, url: "", min_risk: hook.min_risk } }); }}>Remove webhook</button>}
            {test && <span className="count">{test}</span>}
          </div>
          {data.has_secret && !data.webhook.enabled && !dirty && <p className="count" style={{ margin: 0 }}>Saved. Turn it on with the Company webhook switch above.</p>}
          {secret && <Secret value={secret} />}
        </div>
      )}
      <ErrorNote error={err} />

      <h2>Reminders</h2>
      <div className="tablewrap">
        <table>
          <tbody>
            <tr>
              <td><strong>Remind approvers about requests still waiting</strong>
                <div className="count">Announced again on the channels above until someone decides. Requests expire after 24 hours.</div>
                {data.reminders.enabled && (
                  <div className="toolbar" style={{ margin: "10px 0 0" }}>
                    <span className="count">Every</span>
                    <select aria-label="Remind every" value={data.reminders.every_minutes} disabled={!isAdmin}
                      onChange={(e) => save({ reminders: { ...data.reminders, every_minutes: Number(e.target.value) } })}>
                      {intervals.map(([m, l]) => <option key={m} value={m}>{l}</option>)}
                    </select>
                    <span className="count">at most</span>
                    <select aria-label="At most" value={data.reminders.max} disabled={!isAdmin}
                      onChange={(e) => save({ reminders: { ...data.reminders, max: Number(e.target.value) } })}>
                      {[1, 2, 3, 5, 10].map((n) => <option key={n} value={n}>{n === 1 ? "once" : `${n} times`}</option>)}
                    </select>
                  </div>
                )}
              </td>
              <td className="num"><Switch label="Reminders" on={data.reminders.enabled} disabled={!isAdmin}
                onChange={(v) => save({ reminders: { ...data.reminders, enabled: v } })} /></td>
            </tr>
            <tr>
              <td><strong>Escalate to backups when nobody answers</strong>
                <div className="count">A request goes to its own group first (for @staff: staff), skipping anyone who marked themselves unavailable. If nobody decides in time, everyone else who may approve (higher roles) is told too.</div>
                {data.fallback.enabled && (
                  <div className="toolbar" style={{ margin: "10px 0 0" }}>
                    <span className="count">After</span>
                    <select aria-label="Escalate after" value={data.fallback.after_minutes} disabled={!isAdmin}
                      onChange={(e) => save({ fallback: { ...data.fallback, after_minutes: Number(e.target.value) } })}>
                      {[5, 10, 15, 30, 60, 120].map((m) => <option key={m} value={m}>{m < 60 ? `${m} minutes` : `${m / 60} hour${m > 60 ? "s" : ""}`}</option>)}
                    </select>
                  </div>
                )}
              </td>
              <td className="num"><Switch label="Escalate to backups" on={data.fallback.enabled} disabled={!isAdmin}
                onChange={(v) => save({ fallback: { ...data.fallback, enabled: v } })} /></td>
            </tr>
          </tbody>
        </table>
      </div>

      {isAdmin && <ChatChannels />}

      {isAdmin && <Exports />}

      <h2>Your Claude alerts</h2>
      {o && <ClaudeSetup me={o.me.name} connected={!!mine?.claude} reload={reload} />}

      <h2>Who can be reached</h2>
      <div className="tablewrap">
        <table>
          <thead><tr><th>Person</th><th>Role</th><th>WhatsApp</th><th>Claude</th><th className="num">Assistant subscriptions</th></tr></thead>
          <tbody>
            {data.people.map((p) => (
              <tr key={p.name}>
                <td><strong>{p.display}</strong><div className="count">{p.name}</div></td>
                <td>{p.role}</td>
                <td>{p.whatsapp ? <Pill tone={data.whatsapp ? "allow" : "muted"}>phone set</Pill> : "-"}</td>
                <td>{p.claude ? <Pill tone={data.claude ? "allow" : "muted"}>connected</Pill> : "-"}</td>
                <td className="num">{p.events}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
