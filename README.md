<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/owlid-logo-on-dark.svg">
    <img src="docs/brand/owlid-logo.svg" alt="Owlid" width="240">
  </picture>
</p>

# Owlid

**An open-source supervision layer for AI coding agents.** Rules settle the obvious, a lead agent triages the ambiguous, and humans are asked only about what is actually risky, wherever they are: the terminal, a phone (passkey page or WhatsApp), or their AI assistant (Claude, ChatGPT), with alerts and cards in Microsoft Teams and Slack.

> **Status: v1 rewrite in Go, phases 1 to 7 implemented, phase 8 step 1 (Teams and Slack channels) released in v1.0.** Local supervision works for Claude Code, Codex, Cursor and Antigravity CLI (live-validated on Windows). The hub routes risky actions to the right approvers, who are alerted on WhatsApp, Claude or ChatGPT and decide with a passkey, a WhatsApp button, a walk-up QR or from inside their AI assistant; devices verify high-risk approvals themselves, so even a compromised hub cannot approve them. A lead agent settles routine escalations within bounded authority, security monitoring correlates attacks across machines, and every decision is signed evidence. Demo: https://owlid.codetrend.com. Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Evaluation: [eval/README.md](eval/README.md). Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md).
>
> Owlid was previously developed as *Orchid*, a Python prototype for Claude Code only. That code is preserved under the [`v0-python`](https://github.com/EfraHdz-git/owlid/tree/v0-python) tag.

## Screenshots

The console: what agents asked for and how it was decided, every escalation, security findings and the company's tools and policy.

![Owlid console overview](docs/images/console-overview.png)

![Requests across the team](docs/images/console-requests.png)

<img src="docs/images/phone-request.png" alt="A high-risk request on a phone: only the approvers can decide it, with a passkey" width="300">

## Why

Developers now run many agents at once (Claude Code, Codex, Cursor, Antigravity) across several machines. Each one either interrupts constantly or runs with permissions nobody is watching. Owlid sits on the hooks those agents already expose and makes one decision per action:

1. **Rules** decide the obvious cases instantly and explainably. Shell and PowerShell commands are parsed into a syntax tree, so `ls; git push --force` cannot hide behind `ls`.
2. **A lead agent** (optional; Claude on Amazon Bedrock today) triages what rules escalated and answers agents' routine questions, within bounded authority: it may allow only low and medium risk, never what needs a person's passkey.
3. **A human** approves what is risky, on whatever surface they already use. Unanswered requests park safely instead of failing open.

Every decision lands in a tamper-evident audit log (hash chain plus Ed25519 signatures). In team mode, risky actions route to whoever owns that risk, which makes Owlid change management for AI agents.

## Principles

- **The model advises, the human decides.** No LLM can approve a risky action.
- **Supervise actions, never people.** No prompts, keystrokes or productivity metrics are collected.
- **Local-first.** Session content never leaves the machine.
- **Fail safe, not open.** If anything is down, critical rules still hold.

## What works today

| Agent | Hook | Escalations go to | Validated |
|---|---|---|---|
| Claude Code | `PreToolUse` | the agent's own prompt (held even in bypass-permissions mode) | live |
| Codex CLI | `PreToolUse` | parked: `owlid approve <id>`, the local UI, or your phone | live |
| Cursor (agent CLI and editor) | shell, MCP, read and tool hooks, fail-closed | parked (Cursor's `--force` mode runs a hook's "ask") | live |
| Antigravity CLI | `PreToolUse` | parked (skip-permissions mode runs a hook's "ask") | live |
| GitHub Copilot (CLI, VS Code agent mode) | `preToolUse` | parked ("ask" is denied in autopilot and undocumented in VS Code) | tests |
| Autonomous agents (workflows, bots, agent frameworks on servers) | the agent API: `POST /v1/decide` and MCP over HTTP ([guide](docs/deploy/agents.md), [demo](examples/invoice-bot/README.md), [Python](sdk/python/README.md) and [TypeScript](sdk/typescript/README.md) clients) | pending, then approved by a person (phone, hub or `owlid approve`) | tests, live API check |
| Anything else | `owlid run -- <cmd>` or PATH shims | parked; `--wait` blocks until answered | tests |

- **Policy:** a built-in pack (secrets, destructive commands, force pushes, infrastructure, self-protection), YAML layers per user and per repo, and locked **profiles** (`admin`, `staff`, `senior`, `junior`) that local files can tighten but never loosen.
- **Presence:** at your desk, escalations use the agent's prompt; when you are idle they go to your phone (ntfy or WhatsApp) and park if unanswered.
- **Attention router:** flags requests waiting too long, two sessions editing the same file, and agents stuck retrying a blocked action.
- **Local web UI** (`owlid ui`): overview, approvals, activity with a details drawer, sessions, and a policy tester. Loopback only, session token, strict CSP.

**Team features (the hub, `owlid hub`):**

- **Approvers, not just yourself.** Profiles route risky actions to `@senior` or `@staff`; the hub reaches them on WhatsApp (Approve/Deny buttons for low and medium risk) and they decide with a **passkey** on their phone. The requester can never approve their own request.
- **Walk-up override.** A supervisor at your desk scans a QR from your screen and approves with their own passkey.
- **Approvals inside your AI assistant.** The hub is an MCP server (OAuth 2.1): Claude shows an approval card in the chat; approving needs a code from your WhatsApp or your passkey, never the model alone.
- **Tamper-proof by design.** Devices verify high-risk approvals against a team roster an admin signed with their passkey, and escrow their audit chain with the hub (hashes only, never content).
- **Real-time alerts where people already are.** The company picks the channels in the console: WhatsApp, a Claude push (each person's routine), ChatGPT (MCP Events), a signed company webhook, or any mix. Undecided requests are reminded on a schedule.
- **Nobody waits on a slow approver.** If no one answers within a few minutes the agent stops that task and the developer moves on; a later approval becomes a one-time pass for exactly that action (it survives restarts), and the developer is told to let the agent continue.
- **Company tools for every agent.** One `owlid` MCP entry per agent fronts the company's MCP servers: admins approve servers and decide which roles get which tools (anyone can suggest one), credentials stay in the hub and the local daemon (never in agent configs), every call is checked and audited, and tool definitions are pinned so a server cannot silently change them. Each server gets a docs page with examples.
- **Company knowledge, signed.** Admins publish rules and skills; Owlid writes them into each agent's own files (CLAUDE.md, AGENTS.md, GEMINI.md, skills) and serves them as MCP prompts and a search tool. Devices only accept knowledge an admin signed with their passkey.
- **Offboarding in one action.** Removing a person takes the company's tools and knowledge away from every agent on their machines.
- **Team console** at `/console`: requests, devices with audit status, people and roles, company tools and their docs, notifications, policy per profile.

## Quick start

Install the signed release binary (no admin rights needed). The scripts check the archive's SHA-256 against the release's `checksums.txt`, and its cosign signature when cosign is installed.

```sh
# macOS, Linux
curl -fsSL https://raw.githubusercontent.com/EfraHdz-git/owlid/main/install.sh | sh
```

```powershell
# Windows
irm https://raw.githubusercontent.com/EfraHdz-git/owlid/main/install.ps1 | iex
```

Owlid's own policy treats "download and pipe to a shell" as high risk, so you may prefer to download the script, read it, then run it (`curl -fsSLO .../install.sh && less install.sh && sh install.sh`). Or build from source with Go 1.26+: `go install github.com/EfraHdz-git/owlid/cmd/owlid@latest`.

Then:

```sh
owlid service install        # start the daemon (and the tray icon) now and at every logon
owlid init claude-code       # also: codex, cursor, antigravity, copilot
owlid doctor                 # every installed agent should report ok

owlid policy test "ls; git push --force"     # see how a command would be decided
owlid ui                                     # open the local web UI
```

Codex and Antigravity ask you to trust a new hook once (`/hooks` inside each agent).

## Commands

| Command | Purpose |
|---|---|
| `owlid init <agent>` / `owlid uninstall <agent>` | Install or remove hooks, keeping every other hook |
| `owlid doctor` | Health check (exit 0 healthy, 1 degraded, 2 unhealthy) |
| `owlid status` / `owlid ui` | Mode, presence, open approvals, attention signals |
| `owlid approvals` / `approve <id>` / `deny <id>` | Answer parked requests |
| `owlid auto` / `desk` / `away` | Follow presence, or override it |
| `owlid profile list\|show\|use\|clear` | Choose a policy profile |
| `owlid policy test "<cmd>"` (`--pwsh`, `--read`, `--write`) | Explain a decision |
| `owlid run [--wait] -- <cmd>` / `owlid shim add <tool>` | Supervise tools without hooks |
| `owlid mcp install <agent>` / `owlid mcp check` | MCP gateway: company and personal MCP servers behind one `owlid` entry, every tool call checked and audited |
| `owlid mcp review` / `owlid mcp trust <server>` | Review MCP tools held because their definition changed or looks poisoned |
| `owlid notify setup` | Phone notifications (ntfy, WhatsApp) |
| `owlid audit verify\|tail` / `owlid replay` | Audit integrity and policy evaluation |
| `owlid login <hub>` / `owlid logout` | Link this machine to a hub (routed approvals, passkeys) |
| `owlid tokens [--days 7] [--by model]` | Tokens your agents used on this machine and their list-price cost (Claude Code, Codex) |
| `owlid backup list` / `owlid backup restore <id>` | Copies of your agents' conversations, memory and rules (taken every 5 minutes); restore a lost conversation and resume it |
| `owlid admin sign roster` | Admins: review the team roster changes on your own machine and sign them with your passkey (Windows) |
| `owlid hub serve` / `owlid hub user add` / `owlid hub backup` | Run and administer a hub (people, devices, backups) |

## Documentation

- [Architecture](docs/ARCHITECTURE.md): components, policy model, decision routing, agent adapters, threat model
- [Roadmap](docs/ROADMAP.md): phases and the demo that closes each one

## License

[Apache-2.0](LICENSE)
