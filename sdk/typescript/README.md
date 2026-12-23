# @owlid/agent (TypeScript)

Ask Owlid before an autonomous agent acts. No dependencies (`fetch`); Node 22.18+ runs the TypeScript source directly, and it works in any runtime with `fetch`.

```ts
import { Owlid, Denied } from "@owlid/agent";

const owlid = new Owlid(); // OWLID_URL (default http://127.0.0.1:7341) and OWLID_AGENT_KEY

await owlid.check("erp.pay_invoice", { amount: 25000, vendor: "Acme" }, { runId: "invoice-2026-0412" });
await payInvoice(/* ... */); // only after Owlid allowed it

const sendMail = owlid.guard("mail.send", async (a: { to: string; subject: string }) => { /* ... */ });
```

- `check()` resolves when Owlid allows the action. When a person must decide it waits (`wait`, default 900 seconds) and sends the same action again in the same run, which Owlid allows once. A deny, a declined approval or a timeout rejects with `Denied` (with `.decision`).
- `decide()` asks once and never waits.
- A bad, disabled or suspended key rejects with `Unauthorized`.

Guide: [docs/deploy/agents.md](../../docs/deploy/agents.md); API: [docs/agent-api.openapi.yaml](../../docs/agent-api.openapi.yaml).
