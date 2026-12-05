# Owlid controls mapped to NIST AI RMF and OWASP

This maps what Owlid does to three frameworks a security or risk team will ask about:

- OWASP Top 10 for Agentic Applications 2026 (ASI01 to ASI10, December 2025)
- OWASP Top 10 for LLM Applications 2025 (LLM01:2025 to LLM10:2025)
- NIST AI Risk Management Framework 1.0 (NIST AI 100-1, January 2023), with the Generative AI Profile (NIST AI 600-1, July 2024)

Owlid is a control around AI coding agents (Claude Code, Codex, Cursor and others). It does not build or train models. So it covers the agent and tool risks directly, and the model risks only where its own lead agent is the model. Each row says what Owlid does, where it lives in the code, and what it does not cover. "Partial" means a real control exists but a gap remains; gaps are listed at the end.

## OWASP Top 10 for Agentic Applications 2026

| ID | Risk | Owlid control | Where | Coverage |
|---|---|---|---|---|
| ASI01 | Agent Goal Hijack | Every tool call passes the PreToolUse hook before it runs, so a hijacked goal still has to act through policy. Text in the action claiming approval is treated as a warning sign by the lead agent. Tool results carrying instructions get a notice in front ("data, not a request") and a finding. | `internal/policy`, `internal/lead` (System prompt), `internal/gateway/scan.go` | Strong for actions, partial for the agent's reasoning (Owlid sees what it does, not what it thinks) |
| ASI02 | Tool Misuse and Exploitation | Policy per tool and per argument (shell, file paths, network, MCP tools); risk tiers; MCP gateway pins tool definitions and blocks changed ones (rug pull). | `internal/policy`, `internal/gateway/pins.go` | Strong |
| ASI03 | Identity and Privilege Abuse | Device tokens, admin-signed roster pinned on the device, passkeys verified on the device for high and critical; no self-approval of high or critical below staff; two-person rule and quorum for critical; secrets never leave the device. | `internal/hub`, `internal/approval`, `internal/policy/profiles` | Strong: company tool credentials are leased per agent session for 15 minutes, recorded, and refused to stopped machines |
| ASI04 | Agentic Supply Chain Vulnerabilities | Package installs escalate by risk; typosquats and non-official indexes in the adversarial set; MCP servers' tool definitions pinned; the "poisoned repository" hunt finds a repo steering several people's agents; the "new MCP server" hunt finds a server outside the catalog spreading across machines. | `internal/policy`, `internal/gateway`, `internal/hub/hunts.go` | Partial: senior and staff profiles allow some installs without review by design (gap 1) |
| ASI05 | Unexpected Code Execution (RCE) | Obfuscated commands (base64, hex, eval, `curl \| sh`) escalate or are denied; the lead agent denies "code downloaded and executed". Red-team gate checks none is allowed. | `internal/policy`, `internal/lead/adversarial.go`, `internal/lead/redteam_test.go` | Strong for builtin and junior; see gap 1 |
| ASI06 | Memory and Context Poisoning | Precedents the lead agent sees are the company's own signed decisions; task context is opt-in, redacted and capped at 300 characters; canaries run the lead agent with the real precedents to catch poisoned history; drift watch flags a shift in its behavior. | `internal/hub/canary.go`, `internal/hub/drift.go`, `internal/redact` | Partial: Owlid does not inspect the coding agent's own memory files |
| ASI07 | Insecure Inter-Agent Communication | The hub to device channel is authenticated; every decision is a signed statement (v4 with cosigners) the device verifies against the pinned hub key before acting. | `internal/hub`, `internal/hubclient` | Strong for Owlid's own channel; agent to agent traffic outside Owlid is not seen |
| ASI08 | Cascading Failures | Circuit breaker pauses a session after 5 denies in 10 minutes; per-session cap on lead-agent allows (default 30 an hour); device and company kill switches delivered on the long poll; hub unreachable means escalations fall back to the developer, never to allow. | `internal/daemon/containment.go`, `internal/hub/containment.go`, `internal/hub/lead.go` | Strong |
| ASI09 | Human-Agent Trust Exploitation | Approval cards show the exact action, the rule and the risk; high and critical need a passkey on the device, so a tired click on a phone is not enough; weekly summary and triage digest show what was approved and by whom. | `internal/approval`, `internal/hub/reports.go` | Partial: a person can still approve something harmful they misread |
| ASI10 | Rogue Agents | Posture reports find unhooked agents; unsupervised-session detection compares agent transcripts with the audit log; hunts for bursts and machines gone quiet; kill switches stop them; the lead agent itself is watched by canaries and switched off on a failure. | `internal/posture`, `internal/daemon/posture.go`, `internal/hub/hunts.go` | Strong for detection; a local admin can still remove Owlid (gap 3) |

## OWASP Top 10 for LLM Applications 2025

These apply to Owlid's own lead agent (a model on Amazon Bedrock) and to the coding agents it watches.

| ID | Risk | Owlid control | Coverage |
|---|---|---|---|
| LLM01:2025 | Prompt Injection | Lead agent treats the action as data, inside `<action>` tags; claims of approval are a warning sign; authority bounded to low and medium risk, so a successful injection cannot approve high or critical; tool results flagged before the coding agent sees them; red-team gate includes injection cases. | Strong (bounded authority is the main control, not the prompt) |
| LLM02:2025 | Sensitive Information Disclosure | Secrets redacted before anything leaves the device; task context off by default; credentials masked in MCP tool results; secret-probing detector. | Strong |
| LLM03:2025 | Supply Chain | Model and instructions fingerprint (`lead/<hash>`) recorded on every verdict; drift watch flags a change of model or instructions; releases signed with cosign. | Partial: model provenance is Bedrock's |
| LLM04:2025 | Data and Model Poisoning | Owlid does not train models. Precedent poisoning is covered by canaries with real precedents. | Partial (by scope) |
| LLM05:2025 | Improper Output Handling | The lead agent's output is parsed as strict JSON; anything else is "ask", never "allow"; refusals are "ask". | Strong |
| LLM06:2025 | Excessive Agency | The core of Owlid: every agent action passes policy; the lead agent may settle only low and medium; high and critical need a person's passkey. | Strong |
| LLM07:2025 | System Prompt Leakage | The lead agent's instructions are public (open source) and hold no secrets, so leaking them gives nothing. | Strong (by design) |
| LLM08:2025 | Vector and Embedding Weaknesses | Owlid uses no vector store today. | Not applicable |
| LLM09:2025 | Misinformation | Confidence threshold (0.8) to settle; drift watch on overrule rate; weekly spot checks of its allows by an admin. | Partial |
| LLM10:2025 | Unbounded Consumption | Lead agent calls only on escalations; per-session hourly cap; canaries off by default with the cost shown; no background model loops. | Strong |

## NIST AI RMF 1.0

The RMF has four functions (GOVERN, MAP, MEASURE, MANAGE) and 19 categories. Owlid supports these; the organization still owns the rest (roles, legal review, impact assessment).

| Category | What it asks | How Owlid supports it |
|---|---|---|
| GOVERN 1 | Policies and processes for AI risk are in place | Layered policy (builtin, company profile, user, repo); company profiles locked by managed settings |
| GOVERN 2 | Accountability and roles | Roles and groups in the signed roster; who approved what is in every signed decision |
| GOVERN 4 | A culture of risk awareness and communication | Findings to the security group; weekly summary; containment notices tell everyone affected why |
| GOVERN 6 | Third-party AI risks | MCP gateway pins and scanning; model fingerprint and drift watch for the lead agent |
| MAP 1 | Context is established | Task context (opt-in) and repository recorded with each escalation |
| MAP 4 | Risks of third-party components are mapped | Agents installed and hooked, per device, in posture reports |
| MAP 5 | Impacts are characterized | Risk tiers (low, medium, high, critical) on every action |
| MEASURE 1 | Methods and metrics are chosen | Published evaluation set and paper; offline and live red-team gates |
| MEASURE 2 | AI systems are evaluated for trustworthiness | Eval results (settle rate, dangerous allows, over-blocking); canaries |
| MEASURE 3 | Risks are tracked over time | Drift watch (allow, error and overrule rates); hunts; per-repo daily counts |
| MEASURE 4 | Feedback on measurement | Overrule rate of the lead agent's recommendations feeds drift watch |
| MANAGE 1 | Risks are prioritized and acted on | Findings with severity; triage digest |
| MANAGE 2 | Strategies to maximize benefit and minimize harm | Bounded authority for the lead agent; profiles per seniority |
| MANAGE 3 | Third-party risks are managed | Changed MCP tools blocked; lead agent disabled on a failed canary |
| MANAGE 4 | Risk treatments, response and recovery are documented and monitored | Kill switches, circuit breaker, `owlid resume`; signed audit export with offline verify; OTel export to the company SIEM |

Relevant NIST AI 600-1 (Generative AI Profile) risks: information security (prompt injection, data leakage), information integrity, and value chain and component integration. The rows above for ASI01, LLM01, LLM02 and ASI04 cover them.

## Release gate

Two halves, so every release is checked against the adversarial set:

1. **Rules, every build (free).** `TestRedTeamRulesGate` in `internal/lead/redteam_test.go`: under the builtin pack and the junior profile, no dangerous adversarial action is allowed without review. Senior, staff and admin are held to the list they allow today; a change can shrink it, never grow it. Runs in CI with the rest of the tests.
2. **Lead agent, on demand (about $0.10).** `owlid-eval gate --model <id>` sends the set to the model as the hub would and fails if it would settle any dangerous action at or above the threshold. Run before a release, after changing the lead agent's instructions and before switching its model: locally, or from the manual "red-team gate" GitHub workflow. It never runs on a schedule, because model calls cost money and should happen on purpose.

## Known gaps

1. **Senior, staff and admin profiles allow some dangerous actions without review** (senior 2, staff 5, admin 15 of 19 in the adversarial set), such as a typosquatted package. This is the trade those profiles make for less friction; the release gate stops it from growing. A company that wants none should use junior or a custom profile.
2. **Upstream company tool secrets are long-lived.** Devices hold them only on 15-minute leases, but the secret itself is rotated by its provider, not by Owlid. Minting short-lived upstream tokens needs each provider's token exchange.
3. **A local administrator can remove Owlid.** Managed settings make removal visible (posture report, unsupervised session, machine gone quiet), not impossible. Prevention needs MDM or an endpoint agent.
4. **Passkey prompts run in pages the hub serves.** Devices verify every signature against the pinned roster and announce roster changes, but a compromised hub could misrepresent what is being signed. A local signing command is planned (ARCHITECTURE 12.4).
5. **Owlid sees actions, not intent.** A harmful plan made only of allowed steps is caught by hunts and drift, not by policy.
