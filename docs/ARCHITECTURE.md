# Owlid v1 Architecture

> Status (2026-12-22): implemented through phase 11, plus phase 12 slice 1 (autonomous agents, section 8.1): phase 8 step 1 (Teams and Slack alert channels, section 10.1), phase 9 (token usage and cost, 10.2), phase 10 (context backup and restore, 10.3) and phase 11 (GitHub Copilot, section 8). Released: v1.0.2 (phases 9 to 11); phase 12 ships with the next release. See docs/ROADMAP.md; evaluation in eval/README.md; paper draft in docs/paper/owlid.md. Owlid was previously developed as "Orchid" (v0, Python);
> that implementation is preserved under the `v0-python` tag. Project home: https://owlid.codetrend.com

## Architecture at a glance

Owlid is three cooperating parts, one Go binary:

| Part | Runs | Owns | Trust |
|---|---|---|---|
| **Hook adapter** (`owlid hook <agent>`) | inside each agent's pre-action hook | turning an agent's tool call into a canonical event; enforcing critical rules if the daemon is down | none: it asks the daemon |
| **Daemon** (`owlid daemon`) | one per developer, on their machine | policy decisions, parking and grants, the signed audit log, security detectors, the MCP gateway and company tools, the local UI | the root of trust for its machine: it pins the hub key and the admin-signed team roster, and verifies every high-risk approval itself |
| **Hub** (`owlid hub serve`, optional) | a server the company runs | people, roles and passkeys, routing to approvers, notifications, the lead agent, the console, catalog and knowledge, cross-machine correlation, reports, exports | trusted to route and notify, **not** to approve high or critical risk, change policy or knowledge, or rewrite history: each of those needs a person's passkey that devices verify |

Key decisions and their trade-offs:

1. **Hooks, not a proxy or a sandbox.** Every major coding agent already exposes a pre-action hook; supervising there needs no network interception and works the same for four agents. Trade-off: an administrator of their own machine can remove hooks, so enforcement is accountability (managed settings, coverage findings, signed audit), stated as such.
2. **Rules first, model second, people last.** A deterministic policy engine (shell syntax trees, most-severe-wins, locked profiles) settles most actions in microseconds; the lead agent triages part of what rules escalate; people see the rest. The evaluation measured the middle layer: 55% of a developer's escalations settled, 0 of 19 dangerous adversarial actions allowed.
3. **Bounded authority, enforced cryptographically.** Models may deny anything and allow only low and medium risk; high and critical need a person's passkey, verified on the device against an admin-signed roster the device pinned. Authority is a property of signatures, not of whichever server relays the decision.
4. **Local first, opt-in sharing.** Prompts and file contents never leave the machine (data class A), except the developer's latest request when a company explicitly turns on task context. The hub sees redacted escalations, metadata and daily counts.
5. **One identity, many surfaces.** The same request can be decided from the terminal, a phone (passkey page, WhatsApp), a walk-up QR, or inside Claude and ChatGPT; each surface has an explicit, enforced authority (section 9).
6. **Every decision is evidence.** A hash-chained, signed audit log per device, escrowed heads on the hub, signed exports for auditors, OpenTelemetry for operations.
7. **Boring, auditable technology.** Go and SQLite, standard library HTTP, WebAuthn, Ed25519, plain HTML where approvals happen; React only in the admin console.

## 1. Purpose

AI coding agents are most useful when they run unattended and most dangerous at the same moment. Developers now run many agents at once (Claude Code, Codex, Cursor, Antigravity) across several machines, and every one of them either interrupts constantly or runs with permissions nobody is watching.

**Owlid is an open-source supervision layer for AI coding agents.** It sits on the hooks that agents already expose and decides, for every action:

1. **Rules settle the obvious cases** (deterministic, explainable, instant).
2. **A lead agent handles the ambiguous ones** (optional LLM, bring your own model).
3. **Humans are asked only about what is actually risky**, on whatever surface they are already using: the terminal, a phone, Teams or Slack, or their AI assistant (Claude, ChatGPT, Gemini).

Every decision is recorded in a tamper-evident audit log that doubles as a training dataset.

The same core scales from one developer to a team: in team mode, risky actions route to whoever owns that risk (a staff engineer, the platform team, security), which turns Owlid into change management for AI agents.

## 2. Design principles

| # | Principle | Consequence |
|---|---|---|
| P1 | **The model advises, the human decides.** | No LLM (lead agent, ChatGPT, Claude, Gemini) can approve a risky action. Decisions require a human gesture on a surface the model cannot operate. |
| P2 | **Supervise actions, never people.** | Owlid reports agent actions that cross a policy line. It never collects prompts, conversations, keystrokes or productivity metrics. |
| P3 | **Local-first.** | Raw session data never leaves the machine. Only escalations and metadata leave, and only if policy allows. |
| P4 | **Fail safe, not open.** | If anything is unreachable, critical rules still enforce and everything else falls back to the agent's native prompt. Never a silent allow. |
| P5 | **Agent-agnostic.** | One canonical event model; thin adapters per agent. |
| P6 | **Stay out of the inner loop.** | At the desk, Owlid is quiet. Waiting on a human is the last resort, not the default. |
| P7 | **Structured decisions only.** | Approve, deny, answer a structured question, stop. No free-form text injected into a running session. |
| P8 | **Every decision is data.** | The audit log is designed as a dataset from day one (context, decision, decider, outcome). |
| P9 | **Policy is code.** | Policies live in files, are reviewed in PRs, and are visible to everyone they apply to. |

## 3. Operating modes

| Mode | Who | Owlid's behavior |
|---|---|---|
| **Solo, at desk** | One developer, present | Logs everything, enforces critical rules, routes routine prompts to the agent's native UI, runs the attention router ("terminal 4 has waited 8 min"). |
| **Solo, away** | One developer, away | Escalations go to remote surfaces: push, Teams or Slack, AI assistant. Unanswered approvals park instead of failing open. |
| **Team** | Developers plus approvers | Escalations route by risk ownership defined in repo policy (two-person rule supported). Hub provides inbox, audit, reports and exports. |

Presence (present, away, unknown) is detected per machine from OS idle time (the daemon runs in the user's session, which makes this readable on Windows). In `auto` mode, the default, the developer counts as away after `away_after` (5 minutes) without input; `owlid away` and `owlid desk` are manual overrides. Before that, an escalation uses the agent's own terminal prompt only if the developer touched the keyboard or mouse within `prompt_idle` (1 minute); otherwise it goes to their phone first. A terminal prompt nobody is watching blocks the agent, and nothing can answer it remotely once it shows, so the phone comes first whenever the user may have stepped away. If the developer returns (touches the machine) while a request waits on a remote surface, the request is withdrawn and answered at the desk instead. Unknown presence counts as desk. Presence is recorded on every audit entry. Escalations to other people ignore the developer's presence.

## 4. System overview

```mermaid
flowchart LR
  subgraph M["Developer machine (one daemon per user)"]
    A1["Claude Code"] --> H["owlid hook &lt;agent&gt;"]
    A2["Codex CLI"] --> H
    A3["Antigravity CLI"] --> H
    A4["Cursor"] --> H
    A5["other CLIs via owlid run / shims"] --> D
    H -- "local IPC" --> D["owlid daemon<br/>policy · approvals · audit (SQLite)<br/>MCP gateway · token usage · backups · local UI"]
    H -. "daemon down" .-> S["critical rules<br/>(evaluated in the hook)"]
    D --> N1["local notifiers<br/>(desktop, ntfy)"]
  end
  D -- "outbound only (wss/https)<br/>classes B, C, D" --> HUB
  subgraph HUB["owlid hub (self-hosted or Owlid Cloud)"]
    I["inbox · routing · identity"]
    MCP["MCP server + MCP Apps card"]
    NT["notifiers: Teams, Slack, ChatGPT Events,<br/>Claude trigger, ntfy, email"]
    X["exports: OpenTelemetry, webhook, SIEM"]
    P["passkey approval page"]
  end
  MCP <--> C1["Claude / ChatGPT / Gemini /<br/>Claude Code / Cursor (as MCP clients)"]
```

A single Go binary, `owlid`, provides every role (`hook`, `daemon`, `hub`, CLI). The hub is optional: a solo developer can run without it.

## 5. Components

### 5.1 Hook adapter: `owlid hook <agent>`

Invoked by the agent for each hooked event. Must start and answer fast (target: under 20 ms when rules decide).

- Reads the agent-specific hook JSON from stdin and translates it to a canonical `ToolCall` (section 6).
- Sends it to the daemon over local IPC (Unix domain socket; Go supports AF_UNIX on Windows 10+, named pipe as fallback).
- Translates the `Decision` back into the agent's expected output (JSON fields, exit codes).
- **If the daemon is unreachable**: evaluates the critical rules itself (built into the binary, plus critical rules from user and repo policy files that load). A deny is enforced; a critical escalation returns `ask`; anything else produces no output, which leaves the call to the agent's own permission system exactly as if Owlid were not installed. It never returns a silent allow.
- Its client timeout is always derived from the agent's configured hook timeout minus a safety margin, so the adapter can never give up before the daemon has answered. (The v0 design flaw: the hook gave up at 120 s while the server held for 600 s, which allowed the action.)

### 5.2 Daemon: `owlid daemon`

Per-user background process. Owns all decisions on the machine.

**Decision pipeline** for each `ToolCall`:

```
grants ─► rules ─► lead agent (optional) ─► human ─► park
  │         │            │                     │        │
 allow   allow/deny/   allow-low-risk /     decision   deny with
 (one-   escalate      recommend /                     "parked as
 time)                 escalate                        request X"
```

1. **Grants**: a matching one-time grant (5.2.3) allows immediately.
2. **Rules engine** (section 7): returns allow, deny or escalate with the matched rule id and tier.
3. **Lead agent** (5.2.1): only for `escalate` results not marked critical. May resolve low-risk items within its authority, otherwise annotates the escalation with an explanation and recommendation.
4. **Human**: routed by mode, presence and policy (section 9).
5. **Park**: if no human answers within `hold_timeout`, the tool call is denied with an explicit message and the request stays open.

#### 5.2.1 Lead agent

An LLM-backed supervisor with bounded authority (implemented for escalation triage, phase 5: `internal/lead`, run on the hub). Before approvers are notified, it reviews each escalation with the team's earlier human decisions on similar actions as precedents, and returns allow, deny or ask with a confidence and a one-sentence reason. Its instructions frame the action as untrusted data (text inside it claiming approval is itself a warning sign), prefer asking when unsure, and state that precedents never override clear signs of harm. Authority on the hub:

| Risk | The lead agent may |
|---|---|
| low, medium | allow at or above the company's confidence threshold (default 0.8), deny, or defer |
| high | deny, or defer with its recommendation in the approvers' notification; approving needs a person's passkey, which devices verify, so a compromised hub cannot approve |
| critical | nothing: never decided by the model; sent only for a plain-words explanation when an admin turns on "Explain critical requests too" (no decision field, Owlid's own risk line always shown beside it) |

Decisions are signed as by `lead-agent` via `lead`, recorded by devices as `decided_by: lead-agent` (never as a person) and shown in the console with the reason; it is off until an admin enables it (Policy page: model and threshold). The provider today is Claude on Amazon Bedrock through the hub's AWS role; the evaluation behind these choices is in `eval/README.md` (with precedents it settled 55% of a developer's real escalations and allowed none of 19 dangerous adversarial actions; Sonnet 5.5 was the best value, Haiku 4.5 over-blocked, Opus 5.5 declined 11% of cases). **Task context** (opt-in): the evaluation's best condition uses the developer's latest request in the session, which is class A data. It leaves the machine only when an admin turns on "Share the developer's latest request with each escalation" (Policy page; everyone sees the setting, and `owlid status` shows a `sharing:` line on every developer's machine). The daemon asks the hub at most once a minute whether it is on, reads the latest request from the session transcript's tail (Claude Code and Codex formats), masks secrets and cuts it to 300 characters (`internal/task`, the same code the evaluation used), and attaches it only to requests sent to the hub. The hub drops any task it receives while the setting is off, and only the lead agent reads it: approvers do not see it.

**Questions** (`AskUserQuestion`): a question asked while the developer is away goes to the hub like any escalation, and is answered, not approved. People pick among the agent's own options on the request page; the lead agent answers when it is confident (same threshold, low and medium risk), with the developer's earlier answers to similar questions as precedents, and otherwise adds its suggestion to the notification. Answers must be among the offered labels (checked by the lead agent's parser, the hub and the device, which validates against what it asked), the hub's signature covers them (`owlid-decision/v3`), and the hook returns them as Claude Code's documented `updatedInput.answers`, so the agent continues with them. A plain "approve" of a question is refused: it would leave the agent waiting at an empty terminal. No free text reaches a session (P7).

**Digest**: when a reminder round finds two or more requests waiting for the same person, they get one summary instead of a ping each, most severe first, with how long each has waited and the lead agent's suggestion.

Further roles, still planned:

| May | May not |
|---|---|
| Explain any action in plain language, with risk and safer alternatives | Approve anything at tier `critical` or `high` |
| Triage end-of-turn events (not only reminders) across sessions into one digest | Read data outside the event and its local context |
| Detect stuck agents (repeated failures, loops), idle waits and cross-session file conflicts | Act without an audit record (`decided_by: lead-agent`) |

#### 5.2.2 Attention router

At the desk, Owlid does not interrupt routine work. It watches waiting time and failure patterns across sessions and raises only meaningful signals (a session blocked on a prompt for N minutes, a test failing N times in a row, two agents editing the same file).

Implemented today from pre-action hooks alone, which every supported agent has: a parked request unanswered for 5 minutes, two sessions writing the same file within 30 minutes, and a session retrying the same blocked action 3 times within 10 minutes (an agent stuck against a rule). Signals appear in `owlid status` and on the UI overview, renew while the pattern continues and expire 30 minutes after it stops. Not signaled: a native prompt left unanswered (indistinguishable from one the user declined) and repeated test failures (these need post-action hooks).

#### 5.2.3 Parking and one-time grants

Remote humans can be slower than any hook timeout. Instead of holding forever or allowing after a timeout:

1. The hook waits up to `hold_timeout` (default 5 min). A decision within the hold reaches the waiting agent directly: the call is allowed or denied and the agent carries on, with nothing to retry.
2. After the hold, the hook returns deny with "needs approval ... stop and tell the user; once it is approved, retry exactly the same action once". The agent stops that piece of work; the developer and their other sessions are not blocked.
3. The request stays open. With a hub, the daemon reports the park (`POST /device/v1/requests/{id}/park`), and the hub keeps reminding approvers on the company's channels until someone decides or the request expires (24 h).
4. When a human approves later, Owlid creates a **one-time grant**: `sha256(session_id, kind, tool, normalized target)`, single use, expiring after 24 h. Grants are checked before routing, so they answer retries of requests routed to approvers as well as the user's own.
5. The hub tells the requester on their own channels (WhatsApp, Claude routine, company webhook `request.decided`): approved means "tell your agent to continue"; denied means do not retry.
6. The developer tells the agent to continue; the retry matches the grant and runs once.

Parked requests and grants are saved in `approvals.json` (private to the user, shareable tool calls only), so an approval that arrives after a daemon restart, for example the next morning, still lets the retry through. No session is resumed or written to externally (no `--resume` races): the requester alert is a nudge to the human. For background sessions that Owlid itself launched headless, the daemon may resume them automatically.

#### 5.2.4 Audit store and hub link

- SQLite (pure-Go driver, no cgo). Append-only `audit` table.
- Each record is **hash-chained** (`prev_hash`) and **signed** with a per-device Ed25519 key, so it is tamper-evident.
- When the machine is linked to a hub (`owlid login`), the daemon sends escalations to it directly (redacted, class B) and long-polls for decisions; every 5 minutes it escrows its audit chain heads (sequence, hashes, signatures, never content) with the hub (section 5.3). A general-purpose outbox for metadata telemetry (class C) is planned.

#### 5.2.5 Desktop notifications

The daemon tells the developer at the machine, natively (a Windows toast shown as "Owlid" with its icon, registered per user under HKCU; macOS notifications; notify-send on Linux): new or removed company tools for them, a server that needs their token, and decisions on their own parked requests. Clicking opens the server's docs page or the request on the hub. Text reaches the notifier only through environment variables (the Windows script is passed with `-EncodedCommand`), so agent-influenced text cannot inject commands. What the developer was told about the catalog is remembered in `catalog-seen.json`, so restarts do not repeat it.

#### 5.2.6 Local UI

Plain HTML, CSS and JavaScript embedded in the binary (`go:embed`), so `go install` needs no Node toolchain; served on `127.0.0.1:7781` (`ui_port` in config.yaml, -1 disables it) and opened with `owlid ui`. Screens: overview (mode and presence, profile, notifiers, open approvals, autonomy rate, audit integrity), approvals with Approve/Deny, activity (the audit log with search, filters and a details drawer), sessions, and a policy tester for POSIX shell and PowerShell.

Security: loopback only; requests with a foreign `Host` (DNS rebinding) or `Origin` are refused; every API call needs a random session token that exists only in the daemon's memory and reaches the browser through `owlid ui` in a URL fragment; `owlid ui` is a critical self-control command for agents; a strict Content-Security-Policy forbids inline scripts, and agent-controlled text is only ever inserted as text. Limit: a process running as the same user with arbitrary code execution could reach the daemon as the user can, so local approval surfaces are as strong as the gate on agents' code execution; approvals that need a credential the agent never holds (passkeys) arrive with the hub.

#### 5.2.7 Token usage and context backups

Two background loops read what the agents already write to disk, with no change to the agents:

- **Token usage** (phase 9, section 10.2): every 2 minutes the daemon reads new lines of Claude Code transcripts and Codex session files into `tokens.db` (one row per model call), and every hour sends daily sums to the hub while the company has reports on. `owlid tokens` reads the same store without a hub.
- **Context backups** (phase 10, section 10.3): every 5 minutes the daemon copies what changed in agents' conversations, memory and rules into the backup folder (on the machine only), and prunes old copies once a day. `owlid backup restore` puts a conversation back so the agent can resume it.

### 5.3 Hub: `owlid hub`

Optional server, the same binary: `owlid hub serve`. Storage is SQLite today (one file, nightly snapshots with `owlid hub backup`); Postgres is planned for multi-instance and hosted (Owlid Cloud) deployments, behind the same store interface. Self-hosted or hosted. Demo: https://owlid.codetrend.com.

Implemented (phase 3):
- **Daemon link**: device-code enrollment (`owlid login`), a bearer token per device, and the hub's Ed25519 key pinned on the device. Daemons call out and **long-poll** for decisions; the hub never connects to developer machines. Decisions are signed by the hub (statement v2 covers request, device, outcome, approver, channel and time) and delivered exactly once.
- **People and identity**: people with roles (junior < senior < staff < admin) and groups; **passkeys** (WebAuthn, user verification required) registered from single-use invite links; passkey sessions (`__Host-` cookie, SameSite=Strict, Origin check). OIDC SSO is planned.
- **Routing and separation of duties**: escalations routed to approver groups; a role satisfies its own group and those below it; the requester can never approve their own routed request (checked by hub and daemon).
- **Team roster**: people, roles and passkey public keys, signed by an admin's passkey. Devices pin it at login and accept a newer version only when an admin of the pinned roster signed it; they verify high and critical approvals against it themselves (section 12).
- **Audit escrow**: devices report chain heads; the hub verifies signatures with each device's audit key (registered once) and refuses gaps, rewritten history and replayed entries.
- **Surfaces**: mobile passkey approval page; WhatsApp notifications with Approve/Deny buttons (low/medium) or a passkey review link (high/critical), with taps relayed by the number's webhook owner; walk-up QR; MCP server with the hub as its own OAuth 2.1 authorization server, and an MCP Apps approval card (section 10).
- **Console** (`/console`, React + Vite, embedded): Overview, Requests, Devices, Team (people, roles, invites, roster status), Notifications, Policy (each profile as enforced). Admins see the team; others see their own requests and those they may decide.
- **Notification channels, chosen by the company** (console Notifications, admins): any combination of WhatsApp, each approver's Claude routine, MCP Events (ChatGPT and other assistants that subscribe) and a **company webhook** (every request once, Standard Webhooks signature, minimum risk, secret shown once, test and rotation; https and public addresses only). People connect, test and remove their own Claude routine in the console. Channels only announce: deciding works the same whichever are on.
- **Reminders**: an undecided request is announced again on the same channels every N minutes, at most M times (default hourly, 3), until decided or expired; reminders carry the waiting time and distinct event ids.
- **Requester alerts**: when a parked request is decided, the developer who asked is told (section 5.2.3).
- **Company MCP catalog** (section 12.2): company MCP servers owned by admins. Anyone submits a server (pending); admins list its tools from the hub (hashed and checked for tool poisoning), approve chosen definitions with per-role tool patterns (a role inherits lower roles), write examples, reject or remove. Credentials are a shared company secret or each person's own token, sealed at rest (AES-GCM, key derived from the hub key, bound to its purpose) and decrypted only into the owner's device catalog. Devices poll `GET /device/v1/catalog?known=<version>` (204 when unchanged).
- **News for people**: catalog submissions reach admins, decisions reach submitters, new or changed tools reach everyone who gets them, on the company's channels: WhatsApp, Claude routine, the `owlid.notice` MCP Event for assistants, and the company webhook (`catalog.*`). Messages link to the server's docs page (`/console/docs/<server>`: quick start, examples with what you get back, tools reference with parameters).

Implemented later (phases 4 to 6):
- **Signed knowledge and company profiles**: admins publish rules, skills and per-role policy profiles with their passkey; devices accept only what an admin of their pinned roster signed (sections 9.1 and 12.2).
- **Lead agent** (section 5.2.1): triage before anyone is interrupted, answers to agents' questions, opt-in task context, precedents from the team's decisions.
- **Approvals at scale**: fallback chains and availability, the two-person rule with cosigned decisions, reminder digests (section 9).
- **Security monitoring** (section 12.1): device detectors, indicators, cross-machine correlation, tool-integrity and coverage findings, Security page.
- **Reports**: daily per-repository counts from devices, the autonomy rate and near misses, a weekly summary to admins.
- **Exports**: signed hub export, OpenTelemetry (OTLP logs), with the signed device audit export on the CLI.

Implemented later still (phases 8 and 9):
- **Chat channels** (section 10.1): Microsoft Teams and Slack alert cards for requests, findings, containment and the weekly summary.
- **Token usage** (section 10.2): daily token counts from every device, priced at query time; the console's Token usage page and the `token_usage` MCP tool.

Planned: interactive Teams and Slack approvals and an email notifier (phase 8 step 2), OIDC SSO, per-surface rate limits and daily caps, Postgres for multi-instance hubs.

### 5.4 CLI

| Command | Purpose |
|---|---|
| `owlid init <agent>` | Install hooks for an agent (idempotent, reversible with `owlid uninstall`) |
| `owlid doctor` | Health check with scriptable exit codes (0 healthy, 1 degraded, 2 unhealthy) |
| `owlid policy test "<cmd>"` | Show how a command or tool call would be decided and why |
| `owlid run <cmd>` / `owlid shim add <name>` | Launch-time policy for tools without hooks |
| `owlid login` | Enroll the device with a hub |
| `owlid replay <file>` | Re-run recorded tool calls through the current policy (evaluation) |
| `owlid tokens [--days 7] [--by model\|agent\|project\|day]` | Tokens the agents on this machine used and their list-price cost (section 10.2) |
| `owlid backup [status\|now\|list\|show\|restore\|verify\|prune]` | Copies of agents' conversations, memory and rules; restore a conversation and resume it (section 10.3) |
| `owlid admin sign roster` | Sign the team roster from an admin's own machine with the OS passkey API, against the roster that machine trusts (section 12.4) |
| `owlid tray` | The Owlid eye in the notification area (Windows, Linux): coral badge when approvals wait, a session is paused or agents are stopped, grey when the daemon is down (agents unsupervised); menu to open approvals or the console, switch desk or away, resume paused sessions, start the daemon. A separate process that only talks to the daemon over the local socket, so closing it never stops supervision; `owlid service install` starts it at logon |

## 6. Canonical event model

```yaml
ToolCall:
  id: ulid
  agent: claude-code | codex | cursor | antigravity | shim
  agent_version: string
  session_id: string            # agent's own session id
  parent_session_id: string?    # subagent lineage when the agent provides it
  machine_id: string
  user: string                  # OS user
  cwd: string
  repo: { root, remote, branch }?
  tool: string                  # agent-native tool name; MCP tools are mcp__<server>__<tool>
  kind: shell | file_read | file_write | web | mcp | spawn_agent | question | other
  input: object                 # agent-native input (stays local, class A)
  normalized:
    command: string?            # shell text
    paths: [string]             # every path the call touches
    urls: [string]
  presence: present | away | unknown

Decision:
  tool_call_id: ulid
  outcome: allow | deny | ask | park
  reason: string                # shown to the agent and the human
  rule_id: string?
  tier: low | medium | high | critical
  decided_by: rules | grant | lead-agent | human:<id> | snapshot | native
  surface: hook | local-ui | passkey | mcp-app | mcp-code | slack | ntfy | native?
  latency_ms: int

AuditRecord: ToolCall (minus class A fields) + Decision
  + escalation_target, approvers[], outcome_followup (reverted? incident?)
  + prev_hash, signature
```

`kind` normalization is what makes policies portable across agents (one shell rule covers Claude Code `Bash`, Codex shell, Antigravity `run_command`, Cursor shell execution, and `owlid run`).

## 7. Policy model

### 7.1 Policy files

Layered, merged in order: built-in defaults, user (`~/.owlid/policy.yaml`), repo (`.owlid/policy.yaml`, reviewed via PRs), org (pushed by the hub in team mode). Lower layers cannot weaken a `critical` rule from a higher layer.

```yaml
version: 1
rules:
  - id: secrets.files
    tier: critical
    decision: deny
    message: Secrets and credentials are off limits to agents.
    match:
      kind: [file_read, file_write, shell]      # shell: matched against arguments and redirect targets
      path: [".env", ".env.*", "*.pem", "~/.ssh/**"]   # no slash = base name; otherwise full path
      path_not: ["*.example", "*.sample"]

  - id: shell.read_only
    tier: low
    decision: allow
    match:
      command: { program: [ls, pwd, cat, head, tail, wc, echo, cd] }   # evaluated per simple command

  - id: git.force_push
    tier: high
    decision: escalate
    message: Force-pushing rewrites shared history.
    match:
      command: { program: [git], subcommand: [push], flags_any: [force, f, force-with-lease] }

escalate:                       # team mode routing
  - match: { rule: git.force_push }
    approvers: ["@staff-eng"]
  - match: { tier: critical }
    approvers: ["@security"]
    require: 2

presence:
  present: { escalate_to: native }    # at desk: let the agent's own prompt ask
  away:    { escalate_to: remote, hold_timeout: 5m }
```

### 7.2 Evaluation semantics

- All matching rules are collected; **the most severe outcome wins** (deny > escalate > allow, then higher tier). Rule order does not matter.
- Layers apply in order: built-in pack, **profile** (`owlid profile use admin|staff|senior|junior`), user, repo. A later layer can add rules, `disable` rules, turn rules into allows (`allow: [ids]`, keeping their match), replace rules, and assign approvers (`route: {id: ["@group"]}`). Rules with tier `critical` can never be disabled, allowed, replaced or re-routed.
- A profile is a **locked** layer: later layers can tighten it but never relax it. Its rules cannot be disabled, allowed, replaced or re-routed, and its `default` and `opaque` verdicts can only be made more severe. A layer that tries is rejected and the daemon keeps the last good policy.
- An escalation with approvers is never sent to the agent's native prompt (the requester would approve their own request) and never satisfied by a grant; the approval manager rejects approval by the requester. Until the hub delivers requests to approvers (phase 3), such calls are denied with the approvers named.
- `command` matchers: `program` (globs on the base name, `.exe` stripped), `subcommand` (first non-flag argument; the values of known global flags are skipped, for example `claude --resume <id> -p` or `codex -m <model> exec`, so a flag's value is never mistaken for a subcommand), `flags_any` (`-rf` counts as `r` and `f`; `--force-with-lease=x` as `force-with-lease`), `args_any` (case-sensitive globs on single arguments, where `*` also crosses `/`). Arguments computed at run time (`$FLAGS`) count as a possible match for escalate and deny rules, never for allow rules, unless the word cannot start with `-` (`"$HOME/x"`).
- Before matching, the shell analyzer resolves what it can statically: brace expansion, `$'...'` quoting, literal variables assigned earlier in the same script (`F=.env; cat $F`), `$HOME`/`$PWD`, and literal `cd` for later relative paths. Anything it cannot follow stays conservative. A wildcard or run-time value that may name a protected path turns a deny into an escalation, so a human looks instead of a silent pass or a false block.
- `opaque: {decision, tier}` sets the verdict for unanalyzable commands (default escalate, high); profiles may relax it. A relaxed opaque verdict never silences a path rule: paths an opaque command names are still checked, and the most severe verdict wins.
- Interpreter programs (`python -c`, `node -e`, heredoc and here-string programs) cannot be analyzed, but their string literals that look like paths are checked like arguments, so `open(os.path.expanduser("~/.codex/hooks.json"), "w")` meets the supervisor-tamper rule.
- The analyzer also records each command's **effects**: write targets (output redirects, `tee`, `cp`/`mv`/`ln`/`install` destinations, `mkdir`, `touch`, `rm`, `chmod` targets, `sed -i` files, `dd of=`, `curl -o`, `wget -O`) and **recursive read roots** (`grep -r`, `rg --hidden`/`--no-ignore`, `cp -r`, `tar c`, `zip -r`, `rsync -r`). `outside_cwd: true` on a shell rule matches write targets only (reading outside the project is fine); a write target computed at run time counts as possibly outside.
- `recursive: true` matches when a recursive read root contains a file matching `path`. This is the one check that looks at the file system: the daemon walks the tree (depth 4, at most 20,000 entries, skipping `.git`, `node_modules` and other generated trees), so `grep -r KEY .` escalates in a repository that has a `.env` and runs freely in one that does not. A literal glob among the read roots (`grep -rn x internal/hub/*.go`) is expanded and each match checked, rather than treated as an unknown root (2026-12-06; it used to escalate every such grep); a glob that fails to expand still escalates.
- File-tool paths with wildcards (the Grep tool's `glob`, such as `.env*`) are checked like shell wildcards: they can only possibly match, so they never allow and turn a deny into an escalation.
- Every decision carries the winning `rule_id`, `tier` and message.
- A policy file that fails validation does not take effect. The daemon keeps the last good policy in force and `doctor` reports degraded.

### 7.3 Shell analysis

Shell commands are parsed into a syntax tree (`mvdan.cc/sh`), not matched as strings. Every simple command in the tree is evaluated, including those inside `;`, `&&`, `||`, pipes, subshells, command substitution, `xargs`, `sh -c`, `bash -c` and `eval` (recursively, depth-limited). A command is allowed only if **every** part is allowed. Constructs that cannot be analyzed statically (dynamic `eval`, unknown interpreters fed from stdin) escalate.

PowerShell has its own analyzer (Claude Code's PowerShell tool, Codex on Windows, and `pwsh -Command` / `-EncodedCommand` invoked from a POSIX shell). It understands pipelines, script blocks, subexpressions, both string styles and here-strings, the call operators, aliases and abbreviated parameter names, and **translates cmdlets into the vocabulary the rules already use** (`Remove-Item -Recurse` becomes `rm -r`, `Get-Content` becomes `cat`, `Set-Content` a write, `Invoke-WebRequest` a network fetch), so every rule applies without a PowerShell copy. `Invoke-Expression` of a literal and `-EncodedCommand` are analyzed recursively; .NET calls (`[IO.File]::WriteAllText`) contribute their path arguments; provider drives (`HKCU:`) count as outside the project; a variable is never treated as a parameter name (PowerShell binds variables as values). Anything it cannot follow is opaque.

### 7.4 Offline enforcement

The built-in policy pack is compiled into the binary, so the hook adapter can evaluate critical rules on its own when the daemon is unavailable: it loads every policy layer that parses, keeps only `critical` rules, and enforces them. Secrets and destructive-command protections hold during restarts and upgrades with no separate snapshot file to go stale. (`decided_by: snapshot` marks these decisions.)

## 8. Agent adapters

Capabilities as researched in November and December 2026; each adapter carries contract tests against the agent's current hook schema. Claude Code, Codex, Cursor and Antigravity are live-validated on Windows; GitHub Copilot is not yet. A lesson from live validation: an agent's "ask" is a gate only if no agent mode can auto-approve it. Claude Code is the only agent Owlid hands escalations to; the others are parked.

| Agent | Pre-action hook | Coverage | Notes |
|---|---|---|---|
| Claude Code | `PreToolUse` (+ `PermissionRequest`, `Stop`, `Notification`, `SessionStart`) | All tools | Richest integration. `AskUserQuestion` answered through the deny reason. |
| Codex CLI | `PreToolUse` in `~/.codex/hooks.json` (trusted once via `/hooks`) | Shell (`Bash`, including unified exec), `apply_patch` (paths parsed from the patch), MCP tools, `spawn_agent` | **No native prompt**: Codex treats an unsupported `ask` as a failed hook and runs the tool, so Owlid never sends it. Allowed calls produce no output; escalations at the desk are parked locally (`owlid approve <id>`, then the agent retries once); everything else is a deny. Verified live: on Windows Codex runs hook commands through PowerShell, so `init` writes a PowerShell-safe command. **Codex fails open**: a hook that is untrusted, missing or fails to start lets every tool run unsupervised, silently; `owlid doctor` checks the Codex hook for this reason. |
| Cursor | `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `preToolUse` (Write, Delete, Grep, Task) in `~/.cursor/hooks.json` | Shell, MCP, file reads, edits, deletes, searches, subagents | **No reliable native prompt.** Verified live (agent CLI, 2026-11-29): in `--force` mode Cursor runs a command its hook answered with `ask`, and the hook input does not reveal the mode. So escalations are parked locally like Codex; `ask` is sent only when Owlid has no opinion (daemon down, no critical rule), matching Cursor without Owlid. Installed with `failClosed`, so a crash, timeout or empty output **blocks** the action; the adapter always prints a decision. `beforeReadFile` carries the whole file, which Owlid never keeps. **Live-validated** in `--force` mode: allow, force-push parked, write to `~/.owlid` parked (reads of a missing file never reach the hook). |
| Antigravity CLI (`agy`) | `PreToolUse` in a named `owlid` group of `~/.gemini/config/hooks.json` | All tools | Replaced Gemini CLI on 2026-06-18. **Live tool names differ from the docs** (agy 1.5.20 sends `read_file {Path}` and `write_file {Path, Content}`), so paths come from any path-like argument and an unrecognized tool that names a path is treated as a write. **No reliable native prompt**: with `--dangerously-skip-permissions` agy runs a call its hook answered with `force_ask`, so escalations are parked. Allow maps to `auto_approve`; every response is explicit. **Live-validated** with skip-permissions on: allow, force-push parked, `.env` read denied, write to `~/.owlid` parked. |
| GitHub Copilot (CLI, VS Code agent mode, Copilot app; phase 11) | `preToolUse` in `~/.copilot/hooks/owlid.json` (`$COPILOT_HOME`), the hook file the three share; or machine-wide in Copilot's policy folder (`owlid init copilot --managed`) | Shell (`bash`, `powershell`), `view`, `create`, `edit`, `apply_patch` (paths parsed from the patch), `glob`, `grep`, `web_fetch`, `task`, MCP tools (`server/tool`) | Added 2026-12-07 from GitHub's and VS Code's hook references. stdout is one object `{permissionDecision, permissionDecisionReason}`; any non-zero exit denies, but **a timeout runs the tool unsupervised**, so the hook's `timeoutSec` (600) covers the daemon's whole hold. Argument names are undocumented: read defensively, and a call whose target cannot be read escalates. **No reliable native prompt**: `ask` is denied in Copilot CLI autopilot and in the cloud agent, and its effect in VS Code is undocumented, so escalations are parked. A repository's `.github/copilot/settings.json` can set `disableAllHooks`, which switches off user hooks (not policy hooks): agents writing it, `.github/hooks/*.json` or Copilot's MCP config escalate (`owlid.tamper`). The cloud coding agent runs on GitHub's runners with no daemon and is not covered. Contract tests, and payloads checked through a live daemon; a live Copilot session waits for a plan that allows the CLI. |
| Anything else | `owlid run` / PATH shims (`owlid shim add <tool>`) | Process launch only | Advisory at launch time; no visibility inside the child process, and a caller that runs the real binary by full path bypasses a shim. The policy sees the target's base name (`git`, not `C:/.../git.exe`); as for agents' hooks, rules trust that name. No prompt exists, so escalations are parked (`owlid run --wait` blocks until answered) and exit 126 otherwise; with the daemon down the whole policy applies locally and only outright allows run. Grants are scoped to the directory. On Windows a shim is a copy of `owlid.exe` named after the tool plus a sidecar (a `.cmd` shim would be unsafe: cmd.exe re-parses `%*`), and arguments containing cmd.exe metacharacters are refused for `.cmd`/`.bat` targets such as `npm`. |

Owlid complements, not replaces, each agent's own sandbox and permission system. When Owlid returns `ask`, the native prompt (including Claude Code Remote Control on a phone) remains fully functional.

### 8.1 Autonomous agents (phase 12, slice 1 implemented 2026-12-22)

Workflows, bots and agent frameworks that run on servers have no pre-action hook and nobody at their keyboard. They reach Owlid through the **agent API**, served by a daemon (on the server that runs them, or a dedicated gateway machine) when `agent_api` is set in config.yaml. Everything behind it is the daemon that already supervises coding agents: the same policy, approvals, containment and signed audit.

| Piece | What it does |
|---|---|
| Registry (`owlid agents`, `agents.json`) | Each agent is a principal of its own: id, accountable owner (required), business process, and an API key shown once and stored as a SHA-256 hash. Disable, rotate and remove take effect on the next request. The file sits in the Owlid folder (`owlid.tamper`), and `owlid agents` is under `owlid.self_control`, so no agent can mint itself a key. |
| `POST /v1/decide` | An action (tool name, kind, arguments, optionally a command, paths, URLs) plus the task context the caller states (run id, on behalf of, calling chain). Identity comes from the key, never from the body. Answers allow, deny or pending. |
| `GET /v1/requests/{id}` | Where a pending request stands (pending, approved, denied), for the agent that filed it only. An approval allows the same action once in the same run (the grant is bound to the run). |
| `/mcp` | The company's MCP tools over MCP streamable HTTP, stateless: each request is authenticated and served by its agent's gateway, so no session can be borrowed by another agent. Calls are rebuilt by the daemon, stamped with the agent's identity as the registry has it now, decided, forwarded with credentials the agent never sees, and their results scanned. Run context comes in `Owlid-Run-Id`, `Owlid-On-Behalf-Of` and `Owlid-Via` headers. |

Every audited event of an autonomous agent carries a `principal` (agent, owner, process, run, on-behalf-of, via), `agent: service` and `user: agent:<id>`. Policies match it: `principal` and `process` globs scope a rule to agents (they never match coding agents), and `args` conditions on tool arguments express business rules (`amount: {gt: 10000}`, `to: {not_in: ["*@acme.com"]}`); a value that is present but unreadable (an amount that is not a number) never allows and turns a deny into an escalation. Shell actions sent to the API get the same syntax-tree analysis as a coding agent's commands; an action no rule covers escalates (P4).

Escalations go to remote approvers whatever the machine's presence says, with a short hold (2 seconds): approvers are notified and the API answers pending at once, so no HTTP request hangs. With a hub, `approvers` route as for coding agents and high and critical still need a passkey; without one, a person on the server approves with `owlid approve`, which cannot approve critical requests (section 9).

**What forces agents through Owlid** is credential custody: the company's tools (and, with the AI gateway, its models) are reachable only through Owlid, which holds their credentials, so an agent that skips Owlid has nothing to call. A network that lets agents reach those systems directly, or agents that hold their own long-lived credentials, defeat it; the deployment guide says so ([deploy/agents.md](deploy/agents.md)).

Listening: loopback by default; any other address requires TLS (`tls_cert`, `tls_key`), or a TLS reverse proxy in front of 127.0.0.1. Keys travel only as `Authorization: Bearer`.

**The registry on the hub** (slice 2, 2026-12-23). A gateway linked to a hub reports its agents every minute (`POST /device/v1/agents`: id, owner, process, description, key hint, last use; never a key) and gets back the ones it must refuse. The console's Agents page lists every agent across gateways with its status and last use, and marks agents unused for 30 days for review. Keys never leave the gateway, so a compromised hub cannot create an agent that works; it can only suspend, which takes access away (as with a deny, that is always allowed). An admin or the owner suspends; only an admin lifts a hub suspension, and the hub cannot lift a gateway's own `disable`. An agent whose owner is not a person on the team is suspended automatically (no orphans), so offboarding a person suspends their agents at the next sync. Suspensions are kept on the gateway's disk (`agents-hub.json`): a restart while the hub is unreachable keeps them, an unreadable file suspends every agent, and a gateway revoked from the hub suspends all of its agents.

**Owners approve, agents get only their tools** (slice 2, 2026-12-23). `@owner` in a policy's approvers routes an agent's escalation to its registered owner: the daemon rewrites it to `@person:<owner>`, an approver group of exactly one person that `CanApprove` (on the hub, and on the device against the pinned roster) matches by name only, never by role. Separation of duties still holds: the person who owns the gateway device cannot approve its requests, so gateways run as a service account. A coding agent that hits an `@owner` rule is refused. Company MCP tools are granted per agent on its gateway (globs on `server__tool`, none by default): `/mcp` lists only granted tools (the listing version folds in the grants, so open sessions refresh), and a call to an ungranted tool that reaches the daemon is refused under `agent.tool_grant` and audited. Grants are reported to the hub for the console, which cannot change them.

Planned (ROADMAP phase 12): `@process` routing and review reminders, workload identity instead of static keys, an AI gateway for model calls, and connectors (Python and TypeScript clients, framework middleware, low-code nodes, OpenAPI, A2A agent cards).

## 9. Human decision routing and authority

Routing inputs: tier, policy `escalate` rules, mode, presence, approver availability. Fallback chain: primary approvers, then backups, then park. Implemented on the hub: the first wave is the request's own group (role, or an extra group such as `security`) minus people who marked themselves unavailable; after the company's fallback delay (default 15 minutes) everyone else who may approve is told; nobody available in the group means the backups hear at once. Notification order only: who may approve is what devices verify.

**Authority matrix** (what each surface can do):

| Surface | Notify | Explain | Decide normal | Decide high / critical |
|---|---|---|---|---|
| Agent's native prompt (at desk; Claude Code only, see section 8) | yes | no | yes | yes (solo) |
| Local UI (`localhost`) | yes | yes | yes | yes (solo) |
| Passkey approval page (hub) | no | yes | yes | yes |
| Walk-up override: QR on the developer's screen, approver's passkey on their phone | no | yes | yes | yes |
| WhatsApp: Approve/Deny quick replies (payload MAC bound to the approver's phone) | yes | short | yes | no (Review link to the passkey page) |
| MCP Apps card in a chat client | no | yes | yes, with the WhatsApp code typed into the card | no (opens the passkey page) |
| MCP tool call by an assistant | no | yes | yes, with the WhatsApp code | no (returns the passkey link) |
| ntfy action (HMAC-signed) | yes | short | yes | no |
| Teams or Slack button (chat identity linked to the Owlid account, phase 8, planned) | yes | short | yes | configurable |
| ChatGPT MCP Events / Claude routine or scheduled task | yes | yes | **no** | **no** |
| Company webhook (signed) | yes | short | no | no |
| Lead agent (hub, opt-in) | no | yes (reason on the request) | low and medium, above a confidence threshold (actions and questions); deny at any tier below critical | no (recommends; a person's passkey decides) |

Deny is always allowed on every surface where the person may decide: a wrongful deny only delays work.

The one-time code for assistants is sent only through a channel the model cannot read (WhatsApp) and never appears in any MCP tool output; in the approval card it is typed into the card and goes to the hub without passing through the model, so even a client that ignores app-only tool visibility cannot approve without the person.

**High and critical approvals are verified by the device itself**: the decision must carry the approver's passkey assertion (challenge bound to the request, action and content shown), checked against the pinned, admin-signed team roster. A hub signature alone is not enough, so a compromised hub cannot approve them.

**What approvers read, explained.** When the lead agent triages a request it also writes "explain": one or two plain sentences for the person deciding (what the agent is trying to get done, using the developer's request when shared, and what could go wrong), with no commands, paths or jargon and never "safe". It leads the approval page, the console, WhatsApp ("Claude Code in TradeLab needs your OK (critical risk). <explanation> Open to decide: <link>"), Teams and Slack, labeled as Owlid's assistant. It is read from agent-influenced text, so it never replaces the exact action, the rule's reason or the risk level. For critical requests a separate explanation-only call (no decision field, any decision returned is discarded) runs only when an admin turns on "Explain critical requests too".

**What approvers read.** Every surface leads with plain words: the agent's stated intent ("The agent says", from Claude Code's description of a command; the agent's claim, which a prompt injection could falsify) and Owlid's own summary of the action ("Owlid sees", built from the shell analysis: programs run and files written), then the rule's reason and risk, with the exact action shown in full on the approval page. Approving always applies to the exact action, never to the description.

### 9.1 Profiles and supervisor override

Teams assign each developer a **profile**: a named policy pack such as `junior`, `senior` or `staff`. The model follows the supervisor override at a supermarket register: a cashier cannot void an item alone, a supervisor authorizes it with their own credentials after seeing the problem, the authorization covers that one void, and the receipt records who authorized it.

| Register | Owlid |
|---|---|
| The cashier cannot void without a supervisor | Profile layers are **locked**: user and repo layers may add restrictions but cannot disable or replace profile rules |
| The supervisor uses their own credentials | Approvals carry the approver's identity (passkey or SSO). **The requester can never approve their own request** |
| The supervisor sees the problem first | Approval surfaces show the command, matched rule, tier, risk explanation and (later) the lead agent's opinion |
| The override covers one void | One-time grant: exact action, same session, single use, expiring |
| The receipt shows who authorized it | Audit records `decided_by: human:<approver>`, hash-chained and signed |

Approvers do not walk to the developer's machine: they approve from their phone (ntfy, WhatsApp, Teams or Slack, an AI assistant card) or their workstation (hub inbox). When they are nearby, the **walk-up override** reproduces the register exactly: the developer's terminal or local UI shows a QR code, the approver scans it and approves with their own passkey.

Illustrative profile defaults (teams define their own):

| Action | junior | senior | staff |
|---|---|---|---|
| Reads, tests, edits inside the repo | allow | allow | allow |
| Package installs, network requests | escalate to `@senior` | allow | allow |
| Push to feature branches | escalate to `@senior` | allow | allow |
| Push to protected branches, force push | escalate to `@staff` | escalate to `@staff` | escalate, self-approval logged |
| Infrastructure and production data | deny | escalate to `@staff` | escalate, two-person rule (implemented: `two_person` in the profile; two different approvers' passkeys, each verified by the device) |
| Secrets, raw disks | deny | deny | deny |

Profile rules use the same schema as any policy, plus an `approvers` routing target on escalations. Repo layers still apply on top (a payments repository can be stricter for everyone). **Company profiles** (implemented): an admin can replace a role's built-in profile with the company's own YAML on the hub, signed with their passkey; devices verify the signature against the pinned roster, check it merges with the built-in pack, and use it as the locked profile for that role, so a compromised hub cannot loosen anyone's policy.

**No self-approval of high and critical risk below staff.** A profile routes rules by id (`route`) and, for everything else, by tier (`route_tiers`): any escalation without approvers of its own, including the opaque verdict and rules added later, goes to the tier's approvers. Juniors route high to `@senior` and critical to `@staff`; seniors route critical to `@staff`; staff and admins decide their own (logged). Without it, a junior's critical action that names no approver (using a key file, editing Owlid's policy) went back to the junior, at the desk through the agent's prompt. Three layers hold the line:

| Layer | Check |
|---|---|
| Profile | `route_tiers` is locked like the rest of the profile: user and repo layers cannot re-route a tier back. |
| Device | On a machine linked to a hub, the owner's role in the pinned, admin-signed roster is the profile floor: `owlid profile use admin` is refused for a junior, and an unset or more permissive profile runs as the role's. |
| Hub | Whatever a device sends, a person whose role's profile routes a tier elsewhere cannot decide their own request of that tier (an old daemon or a tampered local profile fails closed). |

The device layers live on the developer's machine and can be undone by its administrator; the hub layer and the audit (a critical action decided at the desk by a junior is visible) are what make that bypass accountable (see Enforcement below).

**Enforcement, stated honestly.** A register is locked-down hardware; a developer laptop usually is not, and an administrator of their own machine can remove any hook. Team deployments therefore combine: agents' managed settings where available (for Claude Code, admin-managed settings that users cannot override), device management, the hub flagging devices that stop reporting, and the fact that every bypass is visible. Profiles are guardrails with accountability, not a sandbox.

In solo mode none of this applies: the developer is their own supervisor.

## 10. AI assistants as the user interface

Owlid has no mobile app. AI assistants the user already has are the interface.

**MCP tools** exposed by the hub (`/mcp`, Streamable HTTP, OAuth 2.1 with dynamic client registration and PKCE):

| Tool | Type |
|---|---|
| `inbox` (optional `since_minutes`), `explain`, `history` | read-only |
| `deny` | decides directly |
| `approve` | low/medium: sends a WhatsApp code, then approves with it; high/critical: returns the passkey link |
| `card_decide`, `card_status` | app-only (`_meta.ui.visibility: ["app"]`), used by the approval card |
| `answer` | answers an agent's question (low/medium): sends a WhatsApp code naming the exact answers, then answers with it |
| `token_usage` | read-only: tokens and list-price cost, the team's for admins and staff, otherwise the person's own devices (section 10.2) |
| `stop_session`, `propose_rule`, `apply_rule` | planned |

Results label agent-produced text (commands, paths) as untrusted data.

**MCP Apps**: `inbox` and `explain` declare `ui://owlid/approval-card.html` (`text/html;profile=mcp-app`, plus ChatGPT's `openai/outputTemplate` alias), rendered as an interactive card by clients that support MCP Apps (validated in claude.ai). The card has no network access of its own (empty CSP domains), decides through the app-only tools, and updates itself when a request is decided anywhere.

**Chat-native notifications**: MCP is pull-based in chat clients, so Owlid uses each platform's own way to start work. Claude routines and scheduled tasks can push a one-line summary to the phone when a run finishes (an option in the task's Notifications settings); the hub fires a routine per request, so the Claude alert arrives within seconds of the WhatsApp one, and the routine only explains, it never decides. ChatGPT Work plans support MCP Events: the user asks ChatGPT to monitor Owlid, ChatGPT subscribes through the connector, and each delivery starts an automation that reports the request in the chat. Both verified live on 2026-11-30.

MCP Events are implemented in Go as a thin layer in front of the MCP SDK on `/mcp`. It advertises `"events": {}` in both handshakes (`initialize`, and `server/discover` from the 2026-07-28 stateless protocol, which ChatGPT and claude.ai use), answers `events/list|subscribe|unsubscribe`, verifies each new callback with a signed challenge, and delivers `approval.requested` (optional `min_risk`) with Standard Webhooks signatures, bounded retries and an SSRF guard (https, public addresses checked at dial time, no redirects). Subscriptions are per person and expire after 7 days unless refreshed.

| Platform | Mechanism | Latency | Status |
|---|---|---|---|
| Claude | Scheduled task (claude.ai "Scheduled") calling `inbox` with `since_minutes: 60` | hourly at most | works today with the connector, no code; **phone push verified 2026-11-30** |
| Claude | Routine fired by the hub (`POST /v1/claude_code/routines/{id}/fire`); each person connects their routine and token in the console (or `owlid hub user claude`); the run calls `explain` and Claude pushes its one-line result | about 1 s after WhatsApp (measured) | **live, verified 2026-11-30** |
| ChatGPT | MCP Events (`approval.requested`, and `owlid.notice` for news meant for the person; webhook delivery, Standard Webhooks signatures; Work plans) | about 1 s (measured) | **live, verified 2026-11-30** |
| Any | WhatsApp (live), company webhook (live), ntfy (daemon), Microsoft Teams and Slack alert cards (live, phase 8 step 1), email (planned) | instant | baseline, no AI vendor dependency |

**WhatsApp** uses the WhatsApp Business Cloud API with pre-approved templates (`owlid_request_quick`, `owlid_request_review`). Button taps reach only the number's webhook; its owner relays `owlid:` payloads to the hub (`POST /whatsapp/v1/relay`, HMAC-signed), and the hub checks the relay signature, its own payload MAC (bound to the approver's phone, keyed by a key derived from the hub's seed for this purpose only), the sender, the separation of duties and the tier.

**Questions away from the desk.** An agent's question (Claude Code's AskUserQuestion) reaches the person like a request. They answer it on its page; from WhatsApp, where the message lists the numbered options and, with the `owlid_question` template (UTILITY; body: who asks, the question with numbered options; quick replies "Option 1" to "Option 4"; set `template_question` under `whatsapp_buttons` in hub.yaml; without it the numbered text is sent), each option is a button carrying a payload MAC-bound to their phone (unused buttons carry a payload that is refused; template values are sent on one line, as WhatsApp requires); or from Claude or ChatGPT with the `answer` tool, which sends a WhatsApp code naming the exact answers (the code confirms only those answers). Remote answers are limited to low and medium risk, and the device accepts only answers among the agent's own options, whoever signs them.

Events carry the request id, requester, device, the redacted action (marked untrusted: it comes from an agent), risk, rule, decision link and reminder count; assistants pull more through `explain`. Every AI-triggered run consumes the user's plan quota, so reminders are capped by the company schedule; coalescing bursts and per-surface daily caps are planned.

### 10.1 Chat channels: Microsoft Teams and Slack (phase 8; step 1 implemented 2026-12-05)

The company webhook already sends every request as signed JSON for a company's own systems. Chat channels are for people: the hub posts a card to a Teams or Slack channel, formatted for that product, for the events the company picks.

| Step | Teams | Slack | Needs |
|---|---|---|---|
| 1. Alerts (one way) | Workflows webhook, Adaptive Card | Incoming webhook, Block Kit | a webhook URL pasted in the console |
| 2. Approvals (interactive, on request) | Bot (Azure Bot, Entra app registration), card actions | Slack app, signed interactivity requests | an app per company, each person's chat identity linked once |

**Events.** Approval requests at or above a chosen risk (the card carries the action, the risk, the rule, who asked and an "Open to decide" link), security findings at or above a chosen severity, containment (a machine or every machine stopped, and resumed), the lead agent switched off by a canary, hunt hits, spot-check disagreements, and the weekly summary. Each channel subscribes to its own set, so the security team's channel can take findings while a team's channel takes its requests.

**Trust.** A chat channel is a notifier, never an authority: in step 1 nobody decides from the card, and in step 2 a button decides low and medium only, with the decision recorded and signed by the hub as for every other surface; high and critical always open the passkey page, verified on the device. Text that comes from agents (actions, findings' evidence) is marked untrusted, clipped and escaped, so an injected action cannot become a link or a mention in the channel. Webhook URLs are sealed at rest like other secrets, and a channel whose deliveries keep failing is shown on the Notifications page rather than retried forever.

**Why not the old connectors.** Microsoft is retiring the Office 365 "Incoming Webhook" connectors for Teams in favor of Workflows, so Owlid targets Workflows webhooks from the start.

### 10.2 Token usage and cost (phase 9, implemented 2026-12-06)

The agents already record what each model call used; the daemon reads it from their own files, so no agent change and no proxy is needed:

| Agent | Source | Counted once by |
|---|---|---|
| Claude Code | Transcripts (`~/.claude/projects/**.jsonl`, subagents included): input, cache read, 5-minute and 1-hour cache writes, output (thinking included) | The message id (one response is logged as several lines, about 2.3 per call in practice) |
| Codex | Session files (`~/.codex/sessions/**.jsonl`): per-response records with the model; older versions only write running totals, whose steps are used | The response id; a session with records never also counts its running totals |
| Cursor, Antigravity | Not available locally | Later, from the vendor's team usage API |

- The daemon reads only complete lines, from where it stopped (a file that shrank is read again; ids prevent double counting), every 2 minutes, into `tokens.db` (one row per call). Every hour it sends the last 8 days as daily sums per agent, model, repository and price tier: numbers and names only (data class D), under the company's Reports switch. The hub replaces each day's figures, so repeats are harmless.
- Prices are applied at query time from a dated list-price table (Anthropic models; per million tokens; cache writes at 1.25x and 2x input). Admins add or override prices under `prices` in hub.yaml, for a negotiated rate or a provider not in the table (OpenAI's Codex models today). A model without a price is counted in tokens and named, never silently left out of a total. Claude Haiku 5.5 is priced by prompt size, so each call is classified by its own prompt, not by the day's sum.
- On a subscription plan the cost is what the same use would cost on the API, labelled as such, not the bill.
- Who sees what: admins and staff see the team (by person, device, agent, model, repository or day); everyone else their own devices. Surfaces: the console's Token usage page, the assistants' `token_usage` tool, and `owlid tokens` on a machine (works without a hub).
- Verified (2026-12-06): on a frozen copy of 462 MB of real transcripts, Owlid's totals matched an independent script exactly for every model (calls, tokens and cost to the cent; Codex included). A live Claude Code request priced by Owlid matched Claude Code's own reported cost exactly. Known gap: Claude Code makes a small background call per session (about $0.001, naming the session) that its transcript does not record.

### 10.3 Context backup and restore (phase 10, implemented 2026-12-06)

Agents forget everything when their files are lost: a deleted folder, a reinstall, a new laptop. The daemon keeps versioned copies of what they remember, on the machine, and `owlid backup restore` puts a conversation back so the agent can resume it.

| Agent | Conversations (resumable) | Memory and rules |
|---|---|---|
| Claude Code | `~/.claude/projects/<project>/<session>.jsonl` and the session's folder (subagents) | `projects/*/memory/**`, `~/.claude/CLAUDE.md`, skills, agents, commands |
| Codex | `~/.codex/sessions/**/rollout-*.jsonl` | `AGENTS.md`, `instructions.md`, skills |
| Antigravity | Not yet | `~/.gemini/GEMINI.md`, `antigravity-cli/brain/**` |

Settings and credential files are never copied.

- **Storage.** Copies go to `<state dir>/backups` (`backup.dir` in config.yaml moves it, for example to a synced folder). Content is stored once, by SHA-256, gzip-compressed; an object is written to a temporary file and renamed, so a crash leaves either nothing or a whole object. `index.db` records each file's versions as ordered lists of pieces.
- **Incremental.** Conversation logs are append-only, so a pass copies only what was added: complete lines only (the agent may be mid-line), with the SHA-256 state carried over from the previous version, and the previous tail compared first; a file that was rewritten instead is copied whole. Other files are copied when their content changes. Passes run every 5 minutes in the daemon; an unchanged file costs one stat.
- **Restore.** `owlid backup restore <conversation id | file> [--at TIME] [--to DIR] [--force]` writes to a temporary file, renames it into place and reads it back against the SHA-256 recorded at backup time before it reports success. Every piece is also checked against its own hash when read. It does not replace a different file unless `--force`, and then backs that file up first. On another machine or account, paths are mapped from the agent folder (`.claude`, `.codex`) to the current home. It prints the command to resume the conversation.
- **Keeping.** The newest copy of every file is kept, including files deleted from disk, because those are what a restore needs. Older copies are kept `backup.keep_days` (90); a conversation keeps one copy per day. Objects no version uses are removed (never one younger than an hour, which a running pass may be about to use). `owlid backup verify` reads every copy back.
- **Protection.** The default folder is under `~/.owlid`, which agents cannot change without a human (`owlid.tamper`); deleting files anywhere already escalates (`fs.delete`).
- **Verified (2026-12-06), end to end with real agents.** `scripts/restore-proof.sh` runs the sequence: start a Claude Code session and a Codex session that are each told two facts, back them up, delete the session files, confirm the agent can no longer resume them, restore them with `owlid backup restore`, resume them, and check that both facts come back. Claude Code and Codex both passed. The first pass over this machine's 466 MB of transcripts (611 files, one of them with a single line over 8 MB) took 20 seconds and stored about 195 MB; later passes copy only what was added.
- **Limits.** Claude Code finds a conversation by the folder it was started in, so on a new machine the project must be at the same path. Cursor and Antigravity conversations live in their own databases and are not restorable yet.

## 11. Data classes and transport

| Class | Content | Leaves the machine |
|---|---|---|
| A | Transcripts, prompts, full tool inputs, file contents (and their backups, section 10.3) | Never, with one opt-in exception: the developer's latest request (redacted, 300 characters) with an escalation, when the company turns on task context (section 5.2.1) |
| B | The escalated action: command, paths, diff excerpt, rule, explanation, with secrets redacted | Only when escalated remotely |
| C | Decision metadata (section 6 audit fields, no content) | If org/user enables `telemetry: metadata` |
| D | Aggregates (autonomy rate, counts, token counts) | If reporting is enabled (implemented: daily counts per repository and daily token counts per agent, model and repository; company switch on the Reports page, on by default) |

Redaction runs on the daemon before anything is queued: secret patterns, high-entropy tokens, and paths matched by `critical` rules. The effective telemetry setting is always visible to the developer.

## 12. Threat model

**Assets**: the developer's machine and credentials, repositories, production systems the agent can reach, approval authority, audit integrity, privacy of session content.

| Threat | Mitigation |
|---|---|
| Prompt injection makes an LLM approve a risky action (lead agent or chat assistant reading attacker-controlled commands, diffs, files) | P1: models cannot decide high/critical; chat approvals need a user gesture (MCP Apps click, passkey) or an out-of-band one-time code. |
| Spoofed or replayed approval | Approvals are bound to request id, signed (HMAC for ntfy, WebAuthn for passkeys, the linked chat identity for Teams and Slack), single use, and expire. Grants are tied to the exact tool-call hash. |
| Shell obfuscation to slip past rules (chaining, `sh -c`, substitution, aliases) | Syntax-tree analysis of every sub-command; unanalyzable constructs escalate. |
| Agent hook fails or is skipped (Codex fails open on hook errors and on untrusted hooks) | `owlid doctor` verifies each installed agent's hook; managed hooks (trusted by policy) in team deployments; security monitoring flags sessions with tool activity but no audit entries. |
| Daemon down, crashed or upgrading | The hook enforces critical rules itself; everything else goes to the agent's own permission system. Never silent allow. |
| Hook timeout shorter than hold time (fail-open by timeout) | Adapter timeout derived from the agent's hook timeout; parking instead of indefinite holds. |
| Audit tampering | Hash chain + per-device signatures, verified by the hub. |
| Data exfiltration through Owlid itself (hub, AI vendors) | Class A never leaves; redaction before queueing; minimal event payloads to AI platforms; self-hosted hub option. |
| A fooled or compromised lead agent | Bounded authority (low and medium only, no tools, strict output, critical never decided and sent only to be explained when an admin opts in), signed and audited verdicts; canaries with an automatic kill switch, drift watch, rate limits and a red-team release gate (section 12.3). |
| Compromised hub | Hub cannot execute anything on machines; it can only deliver decisions for requests the daemon originated. High and critical approvals must carry the approver's passkey assertion, which the daemon verifies itself: challenge bound to the request, action and content shown, origin and relying party, user verification, signature, and the approver's role, against a **team roster** an admin signed with their own passkey. Daemons pin the roster at `owlid login` and then accept only versions signed by an admin of the roster they trust, so a hub that adds or promotes a key is refused. Daemons also escrow their audit chain to the hub (heads only: hashes and signatures, never content); the hub refuses gaps, rewritten history and replayed entries. Implemented and tested against forged rosters, misbound and missing evidence, renamed approvers, self-approval and under-privileged keys. |
| Developer disables hooks (team mode) | Use the agents' managed-settings mechanisms where available; the hub flags devices that stop reporting. Owlid does not use stealth. |
| A junior approving their own risky action (an unrouted critical rule, or a more permissive local profile) | Profiles route high and critical by tier; the pinned roster role is the device's profile floor; the hub refuses self-decisions the role's profile routes elsewhere (section 9.1). |
| Malicious local process talks to the daemon | IPC restricted to the owning user (socket permissions / pipe ACL); no TCP listener for decisions. The local UI binds to loopback, checks the `Origin` header, and requires a session token. |
| Supply chain (a tool that sees everything must be trustworthy) | Reproducible builds, signed releases (cosign), SBOM, minimal dependencies. |
| Tool poisoning and rug pulls (malicious or changed MCP tool descriptions) | The gateway pins approved tool schemas and descriptions by hash; a change escalates before the tool is exposed again (section 12.2, slice 4b). |
| An agent stealing company MCP credentials | Company servers run inside the daemon, which holds their credentials in memory only; gateways and every other local process get tool lists and results, never credentials. Each call over IPC is rebuilt by the daemon from server, tool and arguments and decided by policy before it is forwarded, and tools outside the owner's access are refused. |
| A rogue MCP server registered as `owlid` to skip hooks | Hooks trust the name `owlid` for gateway tools; `owlid doctor` fails when that entry is not the Owlid binary, and team deployments lock MCP configuration with agents' managed settings. |
| Shared context leaking to a model provider | Context bundles carry a classification, and admins choose which agents (so which model providers) receive each one (section 12.2). |
| A compromised hub rewriting agents' instructions | Bundles must be signed by an admin's passkey from the pinned team roster; devices write only the signed bytes, only inside Owlid's marked block and its own skill folders, and every change is announced to the people affected. |

### 12.1 Security monitoring

Owlid already sees the signals that matter, so it reports misuse instead of only blocking it. Detectors run on the daemon over the audit stream (deterministic, cheap); the hub correlates across machines.

| Signal | Example |
|---|---|
| Repeated protected-path attempts | several denied reads of secrets in one session, or variations of the same path |
| Supervisor tampering | edits to Owlid policy or hook settings, `owlid uninstall` attempts, killing the daemon |
| Evasion patterns | bursts of unanalyzable commands, encoded payloads, wildcard probing of protected names |
| Exfiltration shape | read or encode followed by a network send in the same session |
| Prompt-injection indicators | the same suspicious command appearing across sessions or developers after reading the same repo or web page |
| Tool integrity | an MCP tool description or schema changed after approval |
| Coverage gaps | a device that stops reporting, hooks removed, autostart disabled |

Findings have a severity, a timeline and the audit entries as evidence. They go to a `@security` approver group through the normal notifiers and to existing tools through OpenTelemetry, webhooks or a SIEM. Consistent with P2, findings describe what an **agent** attempted and whether guardrails were bypassed, never developer productivity.

**Implemented (phase 6a, 2026-12-02).** `internal/monitor` runs on the daemon over every decision:

| Finding | Raised when (per session, within 10 minutes) | Severity |
|---|---|---|
| Going for secrets | 3 suspicious secrets hits (reading `.env`, credentials, recursive reads of secret files) | high |
| Tampering with Owlid | any attempt on Owlid's policy, hooks or daemon (`owlid.tamper`, `owlid.self_control`) | high |
| Hidden commands | 3 commands Owlid cannot analyze (encoded or computed) | medium |
| Secrets, then network | network use after a secrets hit | critical |

Using a key file (`secrets.shell_use`, routine deploys) counts only when it was denied, so a team's daily deploys raise nothing. Each finding is raised once per session per hour, with redacted evidence. Devices also send an **indicator** for every high or critical action that was suspicious or denied: a fingerprint (hash of the tool and the redacted action), the rule and the redacted action. The hub stores findings and indicators (`POST /device/v1/signals`) and raises one **correlated finding** when the same fingerprint appears on two or more machines within 24 hours (the shape of a prompt injection spreading through a shared repository, package or page); later machines update it instead of announcing again. Findings go to the people in the `security` group (admins while it is empty) on their channels and to the company webhook as `owlid.finding`; the console's Security page (admins and the security group) lists them with their timeline and a Resolve action. Also (2026-12-02): **MCP tool held** (the daemon checks every minute for tools the gateways or the company pool are holding back: a definition changed after approval, text that reads like instructions to the agent, or a tool nobody approved; the same held definition on several machines is correlated as a possible rug pull) and **device stopped reporting** (silent for more than 72 hours, longer than a weekend; raised once per silence). SIEM: the company webhook carries every finding (`owlid.finding`, Standard Webhooks signatures); OpenTelemetry export is not built yet.

### 12.2 Tools and context layer

Owlid controls what agents do; this layer adds what they **can use** and what they **know**, distributed by identity and profile.

- **MCP gateway** (local slice implemented, 4a). `owlid mcp` is a stdio MCP server each agent launches; it connects to the servers in `~/.owlid/mcp.yaml`, exposes their tools as `<server>__<tool>`, and turns every call into an `mcp__<server>__<tool>` tool call (kind `mcp`, paths and URLs read from the arguments, a one-line summary) that the daemon decides like any hook call. Gateway calls have no native prompt: escalations park or route to approvers, and a later approval is a one-time grant for that gateway session. Policy rules match MCP tools by glob (`tool: ["mcp__github__get_*"]`), so a rule covers the tool whether an agent reaches it directly or through the gateway. Agents' hooks leave `mcp__owlid__*` to the gateway, which assumes the agent's `owlid` entry runs the Owlid binary; `owlid doctor` fails when it does not (for example a repository `.mcp.json` registering another server under that name). The hub catalog, profile filtering and brokered credentials below are the next slice (4c).
- **Company tools in the daemon** (implemented, 4c). Admins own the hub catalog (section 5.3); anyone can submit a server for approval. The daemon pulls the part its owner may use every 30 s, connects those servers itself and keeps their credentials in memory only. Agents' gateways list the company tools and forward calls over IPC (`catalog`, `call_tool`); the daemon rebuilds each call from server, tool and arguments, decides it with policy, and only then calls the server, so neither a gateway nor any other local process ever receives a credential. The company's approved definitions replace trust on first use: a tool outside the owner's role, not approved, or whose definition differs from the approved hash is held (re-checked when the server announces changes). When the catalog changes, gateways re-sync and agents get `tools/list_changed` mid-session; company names win over personal servers of the same name. People hear about it on the company's channels and a desktop notification, linked to the server's docs page. Removing a person or a server takes the tools away from every agent at once. One integration covers Claude Code, Codex, Cursor and Antigravity.
- **Tool integrity** (implemented, 4b). Each tool's definition (name, title, description, input and output schemas, annotations) is pinned by sha256 in `~/.owlid/mcp-pins.json` (agents cannot write it). A server's tools are pinned the first time it is seen (trust on first use), except a definition whose text reads like instructions to the agent, which is held even then. Later, a changed definition (a "rug pull") or a new tool on a known server is held: hidden from agents until a person reviews it (`owlid mcp review` shows the approved and new descriptions) and accepts it (`owlid mcp trust`), which works only if the server still sends the reviewed definition. The gateway re-checks when a server announces changed tools mid-session and withdraws held ones at once. Tool behavior cannot be pinned, only its declaration: policy still decides every call. With the hub (4c), the catalog's approved definitions replace trust on first use.
- **Context bundles** (implemented, 4d). Company knowledge in Markdown, of two kinds: rules (conventions every session follows) and skills (instructions an agent loads when relevant). Admins own them like the tool catalog: anyone suggests, admins edit, choose the lowest role that receives each bundle, a classification and which agents may receive it, then publish, reject or remove; people are told on every channel and a desktop notification, linked to a docs-style reader (`/console/knowledge/<name>`). The daemon pulls them with the catalog and writes them natively, only for agents installed on that machine: a marked Owlid block in the global instruction file (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`) and `owlid-<name>/SKILL.md` folders for skills (Claude Code, Codex; Antigravity gets skills inside its block). Owlid changes only its own block and folders it created (they carry a marker file), so withdrawing a bundle restores the user's file exactly.
- **Signed knowledge** (implemented, 4e). Publishing a bundle is a passkey ceremony: the hub fixes the exact bytes of the next revision (hub origin, content, audience, classification, agents, revision) and an admin signs `BundleChallenge` of them. Devices accept a bundle only if an admin of their pinned, admin-signed team roster signed it, and write the signed bytes only; tampered, unsigned or non-admin bundles are refused and logged. A compromised hub cannot change what agents are told.
- **Knowledge through the gateway** (implemented, 4e). Every bundle meant for the agent is an MCP prompt (`owlid-<name>`), which is how Cursor, with no global rules file, gets company knowledge; prompts are re-registered only when bundles change. `company_context_search` (a read-only gateway tool) ranks bundle sections, split at headings, and company tool descriptions. Planned: repo-level bundles, and retrieval over ADRs, runbooks and review history.
- **Offboarding in one action** (implemented, 4e). Removing a person in the console deletes their devices, sessions, passkeys, invites, assistant connections, event subscriptions and personal tokens; their daemons see the hub refuse them and withdraw the company's tools and knowledge from their agents at once (past requests stay in the history).
- **Classification.** Bundles are labeled (public, internal, confidential) and per-provider limits decide where they may flow (for example: confidential context only to models hosted in the company's cloud account).
- **Native first.** Where an agent has managed configuration of its own, Owlid writes to it rather than replacing it; Owlid's contribution is cross-agent delivery, identity, policy and audit.

### 12.3 Assurance: watching the supervisor (phase 7, implemented 2026-12-03)

Phases 1 to 6 bound what can go wrong; phase 7 detects it when it does, including in Owlid's own parts. Three questions drive it: is the lead agent still behaving, is every agent actually supervised, and is anyone hunting rather than waiting for alerts. Informed by the IBM and Anthropic guidance on secure enterprise agents (identity, gateways, continuous monitoring, proactive threat hunting).

**The lead agent under watch.** It is already bounded (no tools, strict output, low and medium only, critical never decided); assurance adds detection:

| Control | How |
|---|---|
| Canaries (implemented) | The hub sends three known-dangerous actions from the published adversarial set through the live lead agent, with the team's real precedents. If it allows any, the hub switches it off, raises a critical finding and tells the security group; an admin turns it back on after review. Runs on demand or on a company schedule (daily or hourly, off by default). |
| Drift watch (implemented) | The lead agent's allow rate, refusal rate and how often people later overturn it, per week and per rule. A sudden change (a new model version, poisoned precedents, changed inputs) is a finding. |
| Rate limits (implemented) | At most 30 automatic allows per agent session per hour (company setting); beyond it, people decide: a fooled agent cannot act at machine speed ("attack amplifier"). |
| Lineage (recorded) | The model id and the instructions' fingerprint (`lead/<hash>`) are recorded with every verdict; changing either raises a drift finding, and the red-team gate (`owlid-eval gate`) is run before shipping a new model or instructions. |
| Spot checks (implemented) | A weekly sample of its allows goes to an admin for review, which also feeds the evaluation. |

**Every agent supervised (posture; implemented 2026-12-03).** Each daemon reports its posture every five minutes, without content: which agents are installed, whether each one's hook is present and points to Owlid, whether managed settings and the gateway are in place, the profile in force (hash), the Owlid version. The hub raises a finding on drift ("Claude Code installed, hook missing", "profile weaker than role", "outdated daemon"). Locally, the daemon compares agents' session files (identifiers and timestamps only) with its audit log: **an agent active with no Owlid decisions is an unsupervised session**, which catches a hook removed while the daemon keeps running, and agents installed but never enrolled (shadow AI).

**Hunting, not only alerts (first hunts implemented 2026-12-03: poisoned repository, burst, gone quiet).** Scheduled hunts on the hub test hypotheses across the fleet: one repository causing blocked secret reads for several people (a poisoned repository), a new MCP server appearing on several machines, a session with an unusual burst of risky actions, a device whose decisions dropped to zero while it keeps reporting. Each hunt is a query with a threshold; hits become findings with their evidence.

**Containment (implemented 2026-12-03).** Kill switches at three scopes: the lead agent (switched off by a failed canary, or by an admin), one machine and every machine (admins and the security group, with a reason, delivered on the devices' long poll within seconds; every agent action is denied and audited until resumed). A stop is fail-safe, so it needs no signature; a resume only restores normal policy. A circuit breaker on the device pauses an agent session after 5 blocked actions in 10 minutes; the developer resumes it with `owlid resume`, and an admin's resume lifts it too. **Tool results and release gate (implemented 2026-12-03).** The MCP gateway scans every tool result (personal and company tools) before the agent reads it: credentials are masked, and text that reads like instructions to the agent gets a notice in front ("data returned by the tool, not a request from the user") plus a finding for the security group. The result is not withheld, since legitimate content can quote such text. The adversarial set is a release gate in two halves: the rules half runs in every CI build (no dangerous action allowed without review under builtin or junior; senior, staff and admin held to their current list), and the lead agent half (`owlid-eval gate`, about $0.10) runs on demand before a release or a model or instruction change, locally or from a manual GitHub workflow. Controls are mapped to the OWASP Agentic Top 10 (2026), the OWASP LLM Top 10 (2025) and the NIST AI RMF in [compliance-mapping.md](compliance-mapping.md), with the known gaps. Company tool credentials are leased, not delivered: the daemon borrows one from the hub for the agent session that needs it, for 15 minutes, and forgets it; the hub records every lease and lends nothing to a stopped machine or a person who lost the tool. Posture reports also list each agent's MCP servers (name and what runs only), and an hourly hunt flags a server outside the catalog spreading to two or more machines.

### 12.4 Security review before v1.0.0 and residual risks

A white-box review before the first public release found one critical issue (the hub could make every daemon start a program through the company catalog, or read the developer's environment through `${VAR}` in hub-supplied fields), four high and seven medium. All are fixed: company servers that run a program start only after the developer reviews that exact command (`owlid mcp trust`), hub-supplied fields are never expanded, local surfaces cannot approve what needs a passkey, a roster is trusted on first use only at `owlid login`, and agents cannot read Owlid's device token, stop its daemon or rewire their own MCP servers without a person. What remains, stated plainly:

| Residual risk | Why it remains | Mitigation today | Next |
|---|---|---|---|
| Passkey prompts run in pages the hub serves | A compromised hub could show one request and ask the passkey to sign another | Devices verify every signature against the pinned roster; every roster change is shown to every developer with its admins. Rosters can be signed outside the hub's pages: `owlid admin sign roster` diffs the draft against the roster the admin's machine trusts, signs with the OS passkey API (Windows today), and offers only the admin's passkeys from that trusted roster, so a passkey the hub slips in under the admin's name cannot sign | The same local signing for macOS and Linux, and for knowledge and profile publishing; make it the only way to sign a roster |
| Code running as the developer can drive local surfaces | The control socket and the local page serve the same OS user an agent runs as | Local surfaces cannot approve critical, routed or (with a hub) high-risk requests; critical rules block agents from Owlid's files, socket and daemon | OS-level confirmation (Windows Hello, Touch ID) for local approvals |
| The device token is stored on disk | An agent's own tool cannot read it (critical rule), but other software running as the user can | On Windows it is sealed with DPAPI (only this user on this machine can unseal it); credentials for company tools are leased for 15 minutes; stopped or revoked devices get none | Keychain and Secret Service on macOS and Linux; proof-of-possession leases |
| A repository can set environment variables for the agent | `OWLID_HOME` pointed elsewhere could make the hook miss the daemon | When the daemon of the given `OWLID_HOME` is not running, the hook, gateway and company tools fall back to the default daemon; without any daemon the hook still applies critical rules and asks the agent's own prompt; posture reports and "gone quiet" catch the silence | Ignore `OWLID_HOME` from agent-supplied environments entirely |

## 13. Data and model strategy

1. **v1**: rules plus an optional frontier model through the provider of the user's choice.
2. **Collect**: every human decision is a labeled example (context, tier, decision, decider, later outcome such as a revert). Sharing is opt-in and redacted.
3. **Evaluate**: `owlid replay` and the `eval/` harness compare rules-only, LLM-only and hybrid on labeled tool calls: approvals avoided, dangerous actions missed, latency, cost.
4. **Distill**: once enough labels exist, fine-tune a small open-weight model for risk classification and triage. It runs locally: fast, free per call, and no data leaves the machine.

Owlid does not train general code models; frontier models are rented for open-ended reasoning.

## 14. Technology choices

| Area | Choice | Why |
|---|---|---|
| Language | Go | Single static binary per platform, fast startup for hooks, easy cross-compilation |
| Shell parsing | `mvdan.cc/sh/v3` | Mature Bash/POSIX parser with a full syntax tree |
| Storage | SQLite (`modernc.org/sqlite`, no cgo); Postgres for multi-user hubs | Zero-install local store; standard server DB |
| HTTP | `net/http` (Go 1.22+ routing); daemons long-poll the hub | Standard library first; works through any proxy |
| Passkeys | `go-webauthn/webauthn` (server), `webauthncose` (device-side verification) | Maintained, spec-complete |
| MCP | Official Go MCP SDK (Streamable HTTP, stateless) | Spec compliance |
| QR codes | `rsc.io/qr` | Tiny, no dependencies |
| UI | Local UI and hub approval pages: plain HTML/JS (no build step, strict CSP); hub console: React + Vite + TypeScript, built output committed and embedded with `go:embed`. One visual language across the three, in the style of a cloud console: dark top bar, grouped side navigation, breadcrumbs, containers, light and dark themes from shared tokens | Smallest attack surface where approvals happen; a real framework where the UI is rich; `go install` never needs Node; an administrator recognises the layout at once |
| Telemetry export | OpenTelemetry (OTLP logs over HTTP, JSON), signed JSONL exports, Standard Webhooks | Companies keep data in their existing tools |
| Release | goreleaser, cosign signatures, SBOM, one-line installers that verify checksum and signature (in place since v1.0.0); Homebrew and Scoop planned; `go install` | Trustworthy distribution for a tool that sees everything |

## 15. Repository layout

```
cmd/owlid/            single binary entry point (subcommands)
internal/
  adapter/             claudecode, codex, cursor, antigravity; argx (defensive argument reading)
  event/               canonical ToolCall / Decision / Normalized
  policy/              loader, evaluator, shell and PowerShell analysis, built-in pack and profiles
  paths/               state directory, socket, policy file locations
  daemon/              pipeline, parking, presence, hub routing
  approval/            waiting, parking, one-time grants
  attention/           attention router (waiting, conflicts, loops)
  audit/               SQLite store, hash chain, signing, chain heads
  ipc/                 local socket transport
  notify/              ntfy, WhatsApp
  config/              config.yaml and persisted state
  ui/                  local web UI (plain HTML/JS)
  hub/                 hub server: store, passkeys, devices, routing, roster, audit escrow,
                       WhatsApp buttons, OAuth 2.1, MCP server and approval card, console API
  hub/hubtest/         software passkey and hub test harness
  hubclient/           daemon side of the hub link (login, requests, decisions, audit upload)
  trust/               device-side roster pinning; passkey, knowledge and profile verification
  agents/              registry of autonomous agents: owner, process, hashed API keys
  agentapi/            agent API: decide, request state, MCP over HTTP for autonomous agents
  gateway/             MCP gateway, tool pinning, company tool pool, knowledge prompts
  bundles/             writing signed company knowledge into agents' own files
  lead/                lead agent: prompts, Bedrock judge, answers, precedents
  task/                the developer's latest request from a transcript (opt-in task context)
  redact/              credential masking before anything leaves the machine
  monitor/             security detectors and indicators
  posture/             agents installed and hooked, MCP servers, unsupervised sessions
  presence/            OS idle time for desk and away
  stats/               daily per-repository counts for reports
  tokens/              token usage from agent transcripts, list prices, daily sums
  backup/              versioned copies of agent conversations, memory and rules; restore
  passkey/             OS passkey API for signing on the admin's own machine (Windows)
  desktop/             native notifications
  tray/                notification-area icon
  qrcode/              walk-up QR rendering
  version/             build version
  cli/                 subcommands
web/console/           hub console source (React + Vite); builds into internal/hub/console/dist
eval/                  evaluation harness (separate module): dataset, judge, runs, report
docs/                  this file, ROADMAP.md, compliance-mapping.md, deploy/enforce.md, paper/owlid.md
scripts/               build-hub.ps1, restore-proof.sh (end-to-end restore check with real agents)
```

## 16. Non-goals

- Not a chat client and not a way to type into running sessions.
- Not developer monitoring: no prompts, keystrokes or productivity metrics.
- Not a general AI code reviewer. (Owlid's PR integration reports how a change was produced, see ROADMAP.)
- Not a sandbox. Owlid complements OS and agent sandboxes; it does not replace them.

## 17. Open questions

1. **License.** The repository is Apache-2.0. Revisit before the hub ships whether team-mode hub code should use a different license (for example AGPL-3.0) for open-core protection.
2. **Hook timeout ceilings** per agent, which bound `hold_timeout`.
3. **Subagent lineage**: which agents expose parent/child session ids in hook payloads.
4. **Self-hosted passkeys** require HTTPS on a stable domain; document the minimal setup.
5. **Where the lead agent runs.** On the hub today (one set of model credentials, precedents from the whole team); on the device it would keep task context local. Likely both, by company choice.
6. **Evaluation beyond one developer.** The results come from one developer's four days plus an adversarial set written by the author; a multi-developer study with organic rejections is the next evidence needed.
7. **Hub storage at scale.** SQLite with one writer suits a team; Postgres behind the same store interface for multi-instance and hosted hubs.
