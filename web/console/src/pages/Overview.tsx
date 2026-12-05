import { useLoad } from "../App";
import { duration, viaLabel, type Overview } from "../api";
import { Empty, ErrorNote, Stat, LinkButton } from "../ui";

function Bars({ data, label }: { data: [string, number][]; label: (k: string) => string }) {
  const max = Math.max(1, ...data.map(([, v]) => v));
  if (!data.length) return <p className="sub">No decisions yet.</p>;
  return (
    <div>
      {data.map(([k, v]) => (
        <div className="barrow" key={k}>
          <span>{label(k)}</span>
          <div className="bar"><span style={{ width: `${(v / max) * 100}%` }} /></div>
          <span className="num">{v}</span>
        </div>
      ))}
    </div>
  );
}

export function OverviewPage() {
  const { data: o, error } = useLoad<Overview>("/api/console/overview?tz=" + new Date().getTimezoneOffset(), 10000); // "today" is the viewer's day
  if (error) return <ErrorNote error={error} />;
  if (!o) return <Empty>Loading...</Empty>;
  const open = Object.values(o.open_by_tier).reduce((a, b) => a + (b ?? 0), 0);
  const highOpen = (o.open_by_tier.high ?? 0) + (o.open_by_tier.critical ?? 0);
  const decided = (o.by_status.approved ?? 0) + (o.by_status.denied ?? 0);
  const approvalRate = decided ? Math.round(((o.by_status.approved ?? 0) / decided) * 100) : 0;
  return (
    <>
      <h1>Overview</h1>
      <p className="sub">What your team's agents asked for in the last {o.window_days} days, and how it was decided.</p>
      {o.roster.pending && (
        <div className="card banner" style={{ marginBottom: 16 }}>
          <span className="err">
            {o.roster.version
              ? `People or passkeys changed since roster v${o.roster.version}. Devices keep trusting v${o.roster.version} until an admin signs the new one.`
              : "No signed team roster yet: devices refuse high-risk approvals from the hub until an admin signs one."}
          </span>
          {o.me.role === "admin" ? <LinkButton href="/team" primary>Sign the roster</LinkButton> : <span className="count">Ask an admin to sign it.</span>}
        </div>
      )}
      <div className="cards">
        <Stat label="Waiting now" value={open} hint={highOpen ? `${highOpen} high or critical` : "none high risk"} />
        <Stat label="Decided today" value={o.decided_today} hint={`${decided} in ${o.window_days} days`} />
        <Stat label="Median time to decide" value={duration(o.median_seconds)} hint={decided > 0 ? `approval rate ${approvalRate}%` : "no decisions yet"} />
        <Stat label="Devices" value={o.devices} hint={o.silent_devices ? `${o.silent_devices} silent for 24 h` : "all reporting"} />
      </div>
      <div className="split">
        <div className="card">
          <h2 style={{ marginTop: 0 }}>How people decide</h2>
          <Bars data={Object.entries(o.by_via).sort((a, b) => b[1] - a[1])} label={(k) => viaLabel[k] ?? k} />
          {Object.keys(o.median_seconds_by_via).length > 0 && (
            <p className="sub" style={{ marginTop: 12, marginBottom: 0 }}>
              Median wait: {Object.entries(o.median_seconds_by_via).map(([k, v]) => `${viaLabel[k] ?? k} ${duration(v)}`).join(" · ")}
            </p>
          )}
        </div>
        <div className="card">
          <h2 style={{ marginTop: 0 }}>Rules that ask most</h2>
          <Bars data={o.top_rules.map((r) => [r.rule, r.count])} label={(k) => k} />
        </div>
      </div>
      <p className="sub" style={{ marginTop: 18 }}>
        Roster: {o.roster.version ? `v${o.roster.version} signed by ${o.roster.signer}` : "not signed yet"}.
      </p>
    </>
  );
}
