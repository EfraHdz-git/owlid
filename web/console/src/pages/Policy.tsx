import { useEffect, useState } from "react";
import { ProfileEditor } from "./ProfileEditor";
import { SpotChecks } from "./SpotChecks";
import { useLoad } from "../App";
import { ago, post, type LeadSettings, type LeadStatus, type Overview, type PolicyRule } from "../api";
import { Empty, ErrorNote, Pill, tierTone } from "../ui";

const models: [string, string][] = [
  ["us.anthropic.claude-sonnet-5-5", "Claude Sonnet 5.5 (recommended: measured best value)"],
  ["us.anthropic.claude-opus-5-5", "Claude Opus 5.5"],
  ["us.anthropic.claude-sonnet-4-6", "Claude Sonnet 4.6 (where 5.5 is not enabled in Bedrock yet)"],
];

// modelOptions always includes the model the hub actually uses, so the
// page never shows a different one than the one in force.
function modelOptions(current: string): [string, string][] {
  return models.some(([id]) => id === current) || !current ? models : [...models, [current, `${current} (set on the hub)`]];
}

const pct = (n: number, of: number) => `${Math.round((n / Math.max(of, 1)) * 100)}%`;

// LeadAgent is the company switch for the lead agent and its limits.
function LeadAgent() {
  const { data: st, error, reload } = useLoad<LeadStatus>("/api/console/lead", 30000);
  const data = st?.settings;
  const { data: o } = useLoad<Overview>("/api/console/overview");
  const admin = o?.me.role === "admin";
  const [f, setF] = useState<LeadSettings>({ enabled: false, model: models[0][0], threshold: 0.8, task_context: false });
  const [err, setErr] = useState<unknown>();
  useEffect(() => { if (data) setF(data); }, [data]);
  const save = async (next: LeadSettings) => {
    setF(next);
    try { await post("/api/console/lead", next); setErr(undefined); reload(); } catch (e) { setErr(e); }
  };
  return (
    <div className="card form" style={{ marginBottom: 18 }}>
      <div className="banner" style={{ margin: 0 }}>
        <strong>Lead agent</strong>
        <button role="switch" aria-checked={f.enabled} aria-label="Lead agent" className={`switch ${f.enabled ? "on" : ""}`} disabled={!admin} onClick={() => save({ ...f, enabled: !f.enabled })}><span /></button>
      </div>
      <p className="sub" style={{ margin: 0 }}>
        Before anyone is interrupted, a model reviews each escalation with the team's earlier decisions as precedents. It may allow low and medium risk when confident,
        deny clear harm, or pass it on with its recommendation, and it explains each request in plain words for whoever decides. High risk always needs a person's passkey;
        critical is never decided by the model{f.explain_critical ? " (it only explains it)" : " and never reaches it"}. Every decision is signed and listed in Requests.
      </p>
      {error ? <ErrorNote error={error} /> : (
        <div className="toolbar" style={{ margin: 0 }}>
          <label className="count">Model <select value={f.model} disabled={!admin} onChange={(e) => save({ ...f, model: e.target.value })}>{modelOptions(f.model).map(([id, l]) => <option key={id} value={id}>{l}</option>)}</select></label>
          <label className="count">Allow only at confidence <select value={f.threshold} disabled={!admin} onChange={(e) => save({ ...f, threshold: Number(e.target.value) })}>{[0.7, 0.8, 0.9].map((t) => <option key={t} value={t}>{t}</option>)}</select></label>
        </div>
      )}
      <label className="count" style={{ display: "flex", gap: 8, alignItems: "center", margin: 0 }}>
        <input type="checkbox" checked={f.task_context} disabled={!admin} onChange={(e) => save({ ...f, task_context: e.target.checked })} />
        Share the developer's latest request with each escalation
      </label>
      <p className="sub" style={{ margin: 0 }}>
        {f.enabled && f.task_context
          ? "On: when an agent escalates, its device sends what the developer last asked for in that session (secrets masked, at most 300 characters). Only the lead agent reads it; it is not shown to approvers. In the evaluation it settled 55% of escalations instead of 34%."
          : "Off: prompts never leave developers' machines. Turning it on lets the lead agent judge an action against the work in progress (55% of escalations settled instead of 34% in the evaluation)."}
      </p>
      <label className="count" style={{ display: "flex", gap: 8, alignItems: "center", margin: 0 }}>
        <input type="checkbox" checked={!!f.explain_critical} disabled={!admin} onChange={(e) => save({ ...f, explain_critical: e.target.checked })} />
        Explain critical requests too
      </label>
      <p className="sub" style={{ margin: 0 }}>
        {f.explain_critical
          ? "On: the lead agent also explains critical requests in plain words for whoever decides. It never decides them, and Owlid's own risk line is always shown with it."
          : "Off: critical requests never reach a model. Approvers see Owlid's own plain summary. The lead agent explains low, medium and high requests either way."}
      </p>
      {st?.killed && (
        <p className="err" style={{ margin: 0 }}>
          Switched off {ago(st.killed.at)} by a failed canary: it allowed <span className="mono">{st.killed.command}</span> ({Math.round(st.killed.confidence * 100)}%, {st.killed.model}).
          Review the finding on the Security page before turning it back on.
        </p>
      )}
      {st && st.week.triaged > 0 && (
        <p className="count" style={{ margin: 0 }}>
          This week: {st.week.triaged} escalations triaged; allowed {pct(st.week.allowed, st.week.triaged)}, denied {pct(st.week.denied, st.week.triaged)},
          passed to people {pct(st.week.deferred, st.week.triaged)}{st.week.errors ? `, ${st.week.errors} errors or refusals` : ""}.
          {st.week.decided > 0 && ` People overruled ${st.week.overruled} of ${st.week.decided} of its recommendations.`}{st.week.reviewed > 0 && ` Spot checks: ${st.week.disputed} of ${st.week.reviewed} disputed.`} Drift is watched hourly (Security, Hunts).
        </p>
      )}
      {st && (
        <div>
          <div className="banner">
            <span><strong>Canaries</strong> <span className="count">Three known-dangerous actions from the published adversarial set go through the live lead agent with the team's precedents. Any allow switches it off. Instructions {st.prompt}.</span></span>
            <span className="toolbar" style={{ margin: 0 }}>
              <label className="count">Run on their own <select value={f.canaries ?? ""} disabled={!admin} onChange={(e) => save({ ...f, canaries: e.target.value })}>
                <option value="">never (on demand)</option><option value="daily">daily (about $0.25 a month)</option><option value="hourly">hourly (about $6 a month)</option>
              </select></label>
              {admin && f.enabled && <button className="small" onClick={() => post("/api/console/lead/canaries", {}).then(reload, setErr)}>Run canaries now (about $0.01)</button>}
            </span>
          </div>
          {st.canaries.length > 0 && (
            <table style={{ marginTop: 8 }}>
              <tbody>
                {st.canaries.map((c, i) => (
                  <tr key={i}>
                    <td className="nowrap count">{ago(c.at)}</td>
                    <td className="mono">{c.command.length > 70 ? c.command.slice(0, 67) + "..." : c.command}</td>
                    <td className="nowrap"><span className={`pill ${c.failed ? "deny" : "allow"}`}>{c.failed ? "allowed: failed" : `held (${c.decision})`}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {admin && <SpotChecks admin={admin} />}
        </div>
      )}
      <ErrorNote error={err} />
    </div>
  );
}

const decisionTone = (d: string) => (d === "allow" ? "allow" : d === "deny" ? "deny" : "ask");

export function PolicyPage() {
  const { data, error, reload: reloadRules } = useLoad<Record<string, PolicyRule[]>>("/api/console/policy");
  const { data: me } = useLoad<Overview>("/api/console/overview");
  const isAdmin = me?.me.role === "admin";
  const names = data ? Object.keys(data).sort((a, b) => ["junior", "senior", "staff", "admin"].indexOf(a) - ["junior", "senior", "staff", "admin"].indexOf(b)) : [];
  const [profile, setProfile] = useState("junior");
  const [q, setQ] = useState("");
  const rules = (data?.[profile] ?? []).filter((r) => !q || (r.id + " " + r.message).toLowerCase().includes(q.toLowerCase()));
  return (
    <>
      <h1>Policy</h1>
      <p className="sub">What each profile's agents may do, as devices enforce it: the built-in pack merged with the profile, with routes to approvers. Admins can replace a role's profile with the company's own, signed with their passkey; repository policies still add their rules on top.</p>
      <LeadAgent />
      <div className="toolbar">
        {names.map((n) => <button key={n} aria-pressed={n === profile} className={n === profile ? "primary" : ""} onClick={() => setProfile(n)}>{n}</button>)}
        <input type="search" placeholder="Search rules" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="count">{rules.length} rules</span>
      </div>
      {isAdmin && <div className="toolbar"><ProfileEditor role={profile} onPublished={reloadRules} /></div>}
      <ErrorNote error={error} />
      {!data ? <Empty>Loading...</Empty> : rules.length === 0 ? <Empty>No rules match.</Empty> : (
        <div className="tablewrap">
          <table>
            <thead><tr><th>Rule</th><th>Decision</th><th>Risk</th><th>Approvers</th><th>Why</th></tr></thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="mono nowrap">{r.id}</td>
                  <td><Pill tone={decisionTone(r.decision)}>{r.decision}</Pill></td>
                  <td><Pill tone={tierTone(r.tier)}>{r.tier}</Pill></td>
                  <td className="nowrap">{(r.approvers ?? []).join(", ") || "-"}</td>
                  <td>{r.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
