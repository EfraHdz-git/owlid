import { useState } from "react";
import { useLoad } from "../App";
import { Empty, ErrorNote, Stat } from "../ui";

interface Group {
  name: string; cost: number; unpriced_tokens: number; tokens: number; calls: number;
  input: number; cache_read: number; cache_write_5m: number; cache_write_1h: number; output: number; reasoning: number;
}
interface UsageResp {
  summary: { total: Group; groups: Group[] | null; unpriced_models?: string[]; prices_as_of: string };
  days: number; by: string; team: boolean; reports_on: boolean;
}

const BY = [["person", "Person"], ["device", "Device"], ["agent", "Agent"], ["model", "Model"], ["project", "Repository"], ["day", "Day"]] as const;

function short(n: number): string {
  if (n >= 1e9) return (n / 1e9).toFixed(2) + "B";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e4) return (n / 1e3).toFixed(1) + "k";
  return n.toLocaleString();
}

function cost(g: Group): string {
  if (g.tokens > 0 && g.unpriced_tokens === g.tokens) return "no price";
  const v = "$" + g.cost.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  return g.unpriced_tokens > 0 ? v + " +" : v;
}

export function UsagePage() {
  const [days, setDays] = useState("7");
  const [by, setBy] = useState("person");
  const { data, error } = useLoad<UsageResp>(`/api/console/tokens?days=${days}&by=${by}`, 60000);
  if (error) return <ErrorNote error={error} />;
  if (!data) return <Empty>Loading...</Empty>;
  const s = data.summary;
  const t = s.total;
  const groups = s.groups ?? [];
  const label = BY.find(([k]) => k === by)?.[1] ?? "Name";
  return (
    <>
      <h1>Token usage</h1>
      <p className="sub">
        Tokens your agents used, read on each machine from the agents' own files (Claude Code and Codex), and what they cost at list API
        prices (as of {s.prices_as_of}). On a subscription plan the cost is what the same use would cost on the API, not the bill.
        Devices send counts only: model, repository and day, never prompts or code.
        {data.team ? " You see the whole team." : " You see your own devices."}
      </p>
      <div className="toolbar">
        <select value={days} onChange={(e) => setDays(e.target.value)} aria-label="Period">
          <option value="1">today</option><option value="7">last 7 days</option><option value="30">last 30 days</option><option value="90">last 90 days</option>
        </select>
        <div role="group" aria-label="Group by" style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {BY.map(([k, l]) => <button key={k} className={by === k ? "primary" : ""} aria-pressed={by === k} onClick={() => setBy(k)}>{l}</button>)}
        </div>
      </div>
      {!data.reports_on && <div className="card banner" style={{ marginBottom: 16 }}><span>Reports are off (Reports page): devices do not send token counts.</span></div>}
      {t.tokens === 0 ? <Empty>No token usage reported for this period yet. Devices send their counts every hour.</Empty> : (
        <>
          <div className="cards">
            <Stat label="Cost at list prices" value={cost(t)} hint={t.unpriced_tokens ? `${short(t.unpriced_tokens)} tokens have no price` : "all models priced"} />
            <Stat label="Tokens" value={short(t.tokens)} hint={`${short(t.output)} output`} />
            <Stat label="Model calls" value={t.calls.toLocaleString()} hint={`${groups.length} ${label.toLowerCase()}${groups.length === 1 ? "" : "s"}`} />
            <Stat label="From cache" value={t.tokens ? Math.round((t.cache_read / t.tokens) * 100) + "%" : "0%"} hint="of all tokens, billed at a fraction" />
          </div>
          <div className="tablewrap">
            <table>
              <thead><tr><th>{label}</th><th className="num">Calls</th><th className="num">Input</th><th className="num">Cache read</th><th className="num">Cache write</th><th className="num">Output</th><th className="num">Tokens</th><th className="num">Cost</th></tr></thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.name}>
                    <td className={by === "model" || by === "project" ? "mono" : ""}>{g.name}</td>
                    <td className="num">{g.calls.toLocaleString()}</td>
                    <td className="num">{short(g.input)}</td>
                    <td className="num">{short(g.cache_read)}</td>
                    <td className="num">{short(g.cache_write_5m + g.cache_write_1h)}</td>
                    <td className="num">{short(g.output)}</td>
                    <td className="num">{short(g.tokens)}</td>
                    <td className="num">{cost(g)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {s.unpriced_models?.length ? (
            <p className="sub" style={{ marginTop: 12 }}>
              No list price for {s.unpriced_models.join(", ")}: counted in tokens, not in cost ("+" marks a cost without them).
              An admin can set a price under <span className="mono">prices</span> in hub.yaml.
            </p>
          ) : null}
        </>
      )}
    </>
  );
}
