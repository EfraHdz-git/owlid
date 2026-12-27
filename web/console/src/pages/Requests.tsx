import { useMemo, useState } from "react";
import { useLoad } from "../App";
import { ago, duration, viaLabel, type Req } from "../api";
import { Drawer, Empty, ErrorNote, Fields, Pill, statusTone, tierTone, LinkButton } from "../ui";

const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 3) + "..." : s);

export function RequestsPage() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [tier, setTier] = useState("");
  const [days, setDays] = useState("30");
  const [sel, setSel] = useState<Req | null>(null);
  const qs = new URLSearchParams({ status, tier, days, q }).toString();
  const { data, error } = useLoad<Req[]>("/api/console/requests?" + qs, 8000);
  const rows = useMemo(() => data ?? [], [data]);
  return (
    <>
      <h1>Requests</h1>
      <p className="sub">Every escalation your team's agents raised. Select an action for details.</p>
      <div className="toolbar">
        <input type="search" placeholder="Search actions, rules, people, devices" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
          <option value="">all statuses</option>
          {["open", "approved", "denied", "closed", "expired"].map((s) => <option key={s}>{s}</option>)}
        </select>
        <select value={tier} onChange={(e) => setTier(e.target.value)} aria-label="Risk">
          <option value="">all risks</option>
          {["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}
        </select>
        <select value={days} onChange={(e) => setDays(e.target.value)} aria-label="Period">
          <option value="1">last day</option><option value="7">last 7 days</option>
          <option value="30">last 30 days</option><option value="90">last 90 days</option>
        </select>
        <span className="count">{rows.length} shown</span>
      </div>
      <ErrorNote error={error} />
      {!data ? <Empty>Loading...</Empty> : rows.length === 0 ? <Empty>No requests match.</Empty> : (
        <div className="tablewrap">
          <table>
            <thead><tr><th>Action</th><th>Risk</th><th>Status</th><th>Requested by</th><th>Decided by</th><th className="num">Asked</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>
                    <button className="link" onClick={() => setSel(r)}>{clip(r.explain || r.intent || r.sees || r.action, 90)}</button>
                    {(r.intent || r.sees) && <div className="count mono">{clip(r.action, 70)}</div>}
                  </td>
                  <td><Pill tone={tierTone(r.tier)}>{r.tier}</Pill></td>
                  <td><Pill tone={statusTone(r.status)}>{r.status}</Pill></td>
                  <td className="nowrap">{r.owner}<div className="count">{r.device}</div></td>
                  <td className="nowrap">{r.decided_by ? <>{r.decided_by}<div className="count">{viaLabel[r.via ?? ""] ?? r.via}</div></> : "-"}</td>
                  <td className="num nowrap">{ago(r.created)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Drawer title="Request" open={!!sel} onClose={() => setSel(null)}>
        {sel && (
          <>
            <Fields rows={[
              ["Owlid's assistant", sel.explain ?? ""],
              ["The agent says", sel.intent ?? ""],
              ["Owlid sees", sel.sees ?? ""],
            ]} />
            <p className="mono card">{sel.action}</p>
            <Fields rows={[
              ["Status", <Pill tone={statusTone(sel.status)}>{sel.status}</Pill>],
              ["Risk", <Pill tone={tierTone(sel.tier)}>{sel.tier}</Pill>],
              ["Why", sel.message],
              ["Rule", sel.rule],
              ["Lead agent", sel.lead && !sel.lead.error && sel.lead.decision ? `${sel.lead.decision} (${Math.round(sel.lead.confidence * 100)}%): ${sel.lead.reason}` : ""],
              ["Approvers", (sel.approvers ?? []).join(", ") || "the owner"],
              ["Requested by", `${sel.owner} on ${sel.device}`],
              ["Agent", `${sel.agent} · ${sel.tool}`],
              ["Project", <span className="mono">{sel.project}</span>],
              ["Asked", new Date(sel.created).toLocaleString()],
              ["Decided", sel.decided_by ? `${sel.decided_by} via ${viaLabel[sel.via ?? ""] ?? sel.via}, after ${duration((new Date(sel.decided_at).getTime() - new Date(sel.created).getTime()) / 1000)}` : ""],
              ["Request id", <span className="mono">{sel.id}</span>],
            ]} />
            {sel.status === "open" && (sel.can_decide
              ? <p style={{ marginTop: 18 }}><LinkButton href={`/r/${sel.id}`} primary>Open to decide</LinkButton></p>
              : <p className="sub" style={{ marginTop: 18 }}>{sel.why}</p>)}
          </>
        )}
      </Drawer>
    </>
  );
}
