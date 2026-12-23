# Autonomous agents: the agent API

Coding agents reach Owlid through their hooks. Autonomous agents (workflows, bots, agent frameworks running in business processes) reach it through the **agent API**: they ask before they act, and they reach the company's tools only through Owlid. Every call goes through the same policy, approvals and signed audit as a coding agent's, with the agent's own identity on it. Design: [ARCHITECTURE 8.1](../ARCHITECTURE.md). A runnable demo: [examples/invoice-bot](../../examples/invoice-bot/README.md).

## 1. Turn it on

On the machine that runs the agents (or a dedicated gateway machine), run the daemon as a service account and add to `~/.owlid/config.yaml`:

```yaml
agent_api:
  addr: 127.0.0.1:7341        # agents on this machine, or behind a TLS reverse proxy
  # addr: 0.0.0.0:7341        # other addresses need TLS:
  # tls_cert: /etc/owlid/agent-api.crt
  # tls_key: /etc/owlid/agent-api.key
```

Restart the daemon. A notifier (`owlid notify setup`) or a hub link (`owlid login`) lets approvers decide from their phone; without one, a person on that machine approves with `owlid approve <id>`.

## 2. Register each agent

```sh
owlid agents add invoice-bot --owner maria --process accounts-payable --description "Pays approved supplier invoices"
```

The key is printed once and Owlid keeps only a hash. Put it in the agent's secret store (a vault, the platform's secrets), never in code or a repository. `owlid agents list` shows owners and key hints; `rotate`, `disable` and `remove` take effect on the next request.

## 3. Write the rules for the business

To send an agent's escalations to the person accountable for it, route them to `@owner` (with a hub, that person approves with their passkey; no role stands in for them). `@person:<name>` names one person directly.


Rules go in the policy layers as usual (`~/.owlid/policy.yaml` on the gateway machine, or the company's profile). Rules can match tool arguments, the agent, and its process:

```yaml
version: 1
rules:
  - id: payments.routine
    tier: low
    decision: allow
    match: { tool: ["erp.pay_invoice"], args: { amount: { lte: 10000 } } }

  - id: payments.large
    tier: high
    decision: escalate
    message: Payments over 10,000 need finance approval.
    match: { tool: ["erp.pay_invoice"], args: { amount: { gt: 10000 } } }

  - id: email.external
    tier: medium
    decision: escalate
    message: Email to people outside the company.
    match: { tool: ["mcp__mail__send"], args: { to: { not_in: ["*@acme.com"] } } }

  - id: crm.bulk_export
    tier: high
    decision: deny
    message: No agent exports the whole CRM.
    match: { tool: ["crm.export_*"], process: ["*"] }

route:
  payments.large: ["@owner", "@finance"]   # the agent's owner, or finance
```

`args` keys are dotted paths into the arguments (`payment.amount`); `gt`, `gte`, `lt`, `lte` compare numbers (text such as `"12,000.00"` is read as a number); `in` and `not_in` are globs, ignoring case; for a list (several recipients) any element counts. A value that is present but unreadable never allows. `principal` and `process` are globs on the agent id and its process, and never match coding agents. Anything no rule covers escalates. The built-in protections (secrets, destructive commands, Owlid's own files) apply to agents as well.

## 4. Call it

Ask before acting, from any language:

```sh
curl -s https://owlid-gateway.internal:7341/v1/decide \
  -H "Authorization: Bearer $OWLID_AGENT_KEY" \
  -d '{"action": {"tool": "erp.pay_invoice", "args": {"amount": 25000, "vendor": "Acme Paper"}},
       "run_id": "invoice-2026-0412", "on_behalf_of": "ap-queue"}'
```

```json
{"id": "...", "outcome": "pending", "tier": "high", "rule_id": "payments.large", "request_id": "01a2...",
 "reason": "Owlid: Payments over 10,000 need finance approval. (rule payments.large, tier high). It waits for a person's approval as request 01a2.... Do not act yet. Poll GET /v1/requests/01a2...; once it is approved, send the same action again with the same run_id."}
```

- `allow`: go ahead. `deny`: do not, and do not retry; `reason` says why.
- `pending`: a person must decide. Poll `GET /v1/requests/<request_id>` (`pending`, `approved`, `denied`); once approved, send the same action with the same `run_id`, which is allowed once.

The clients do this for you, including the wait and the retry in the same run: [Python](../../sdk/python/README.md) (standard library only) and [TypeScript](../../sdk/typescript/README.md) (`fetch`, no dependencies). The API itself is described in [agent-api.openapi.yaml](../agent-api.openapi.yaml).

```python
from owlid_agent import Owlid
owlid = Owlid()
with owlid.run("invoice-2026-0412"):
    owlid.check("erp.pay_invoice", {"amount": 25000, "vendor": "Acme Paper"})   # waits for a person if needed
    pay_invoice(...)
```

Without a client, a small Python helper:

```python
import os, time, requests

OWLID = "https://owlid-gateway.internal:7341"
HEADERS = {"Authorization": f"Bearer {os.environ['OWLID_AGENT_KEY']}"}

def owlid_check(tool, args, run_id, wait=900):
    body = {"action": {"tool": tool, "args": args}, "run_id": run_id}
    d = requests.post(f"{OWLID}/v1/decide", json=body, headers=HEADERS, timeout=30).json()
    if d["outcome"] == "pending":
        state, deadline = "pending", time.time() + wait
        while state == "pending" and time.time() < deadline:
            time.sleep(10)
            state = requests.get(f"{OWLID}/v1/requests/{d['request_id']}", headers=HEADERS, timeout=30).json()["state"]
        if state != "approved":
            raise PermissionError(f"Owlid: request {d['request_id']} is {state}")
        d = requests.post(f"{OWLID}/v1/decide", json=body, headers=HEADERS, timeout=30).json()  # allowed once
    if d["outcome"] != "allow":
        raise PermissionError(d["reason"])

owlid_check("erp.pay_invoice", {"amount": 25000, "vendor": "Acme Paper"}, run_id="invoice-2026-0412")
pay_invoice(...)  # only after Owlid allowed it
```

Agent frameworks call this from a tool wrapper or a before-tool callback, so every tool goes through it.

## 5. Give agents their tools through Owlid

An agent reaches no company tools until you grant them, on the gateway:

```sh
owlid agents tools invoice-bot "erp__read_*,erp__pay_invoice,mail__send"   # "none" revokes them all
```

Then point the agent's MCP client at `https://<gateway>/mcp` (MCP streamable HTTP) with the same `Authorization` header, and optionally `Owlid-Run-Id`, `Owlid-On-Behalf-Of` and `Owlid-Via` (comma-separated calling agents). It lists the company's MCP servers from the catalog; each call is decided with the agent's identity and forwarded with credentials Owlid holds. A call that needs approval returns an error saying so, with the request id; once approved, the same call with the same run id goes through once.

## 6. See every agent on the hub

Link the gateway machine to the company's hub (`owlid login https://<hub>`, as a service account person with the role whose tools the agents need). It then reports its agents every minute, and the console's **Agents** page lists them all: owner, process, gateway, status and last use, with agents unused for 30 days marked for review.

- An admin or the agent's owner can **suspend** an agent from the console; the gateway refuses its key within a minute. Only an admin lifts a suspension.
- An agent whose owner is not a person on the team is suspended automatically: removing someone from the team suspends their agents.
- Keys never go to the hub. The hub can take access away but cannot give it: new agents and keys are made only on the gateway (`owlid agents add`).

## 7. Make it the only way in

An API cannot force anyone; custody of credentials can. To make Owlid the layer every agent goes through:

1. **Owlid holds the credentials** for the systems agents act on (the company MCP servers in the catalog). Agents get an Owlid key, never the ERP's, CRM's or mail system's.
2. **The network agrees**: agent workloads may reach the Owlid gateway, not those systems directly (security groups, network policies, egress rules).
3. **One key per agent, rotated**: a leaked key is disabled in one command, and every action it took is in the audit with its owner.

Agents that keep their own long-lived credentials, or a network that lets them call the systems directly, can skip Owlid; the audit then shows silence, not compliance.
