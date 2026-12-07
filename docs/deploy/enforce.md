# Enforcing Owlid on developer machines

Owlid works through the hooks agents already expose. On a machine the developer administers, any hook can be removed, so a team deployment combines three things: the agents' own **managed settings** (which users cannot override), **device management** (MDM) to deliver them, and the hub's **visibility** (a device that stops reporting becomes a security finding after 72 hours). Owlid does not use stealth. This guide is about the first two; the honest limit is at the end.

Sources were checked on 2026-12-02; agents change, so re-check them against the versions you deploy.

## Claude Code

Claude Code reads managed settings from a system location, and "nothing in your own settings files or `--settings` overrides a managed key" ([settings](https://code.claude.com/docs/en/settings.md)).

| OS | Managed settings | Managed MCP servers |
|---|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` | `/Library/Application Support/ClaudeCode/managed-mcp.json` |
| Linux, WSL | `/etc/claude-code/managed-settings.json` | `/etc/claude-code/managed-mcp.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` | `C:\Program Files\ClaudeCode\managed-mcp.json` |

They can also be delivered by MDM (macOS profile domain `com.anthropic.claudecode`; Windows `HKLM\SOFTWARE\Policies\ClaudeCode`, value `Settings`) or as server-managed settings for cloud sessions ([managed settings](https://code.claude.com/docs/en/managed-settings.md)). The `HKCU` registry is user-writable and is not a lock.

Generate both files for a machine, with the exact hook command for where Owlid is installed:

```
owlid init claude-code --managed --exe "C:\Program Files\Owlid\owlid.exe"
```

What the output does:

- **`allowManagedHooksOnly: true`**: Claude Code runs only the hooks from managed settings and ignores user, project and plugin hooks. Managed hooks cannot be disabled by `disableAllHooks` in user or project settings, only at the managed level ([hooks](https://code.claude.com/docs/en/hooks.md)). Owlid's PreToolUse hook (matcher `.*`) is the one managed hook.
- **`permissions.disableBypassPermissionsMode: "disable"`**: nobody can switch to bypass mode, which would skip prompts ([permissions](https://code.claude.com/docs/en/permissions.md)). Note: the settings reference lists this key as a boolean while the permissions page uses `"disable"`; check it against your build. Whether it also blocks the `--dangerously-skip-permissions` flag is not stated in the docs; test it.
- **`permissions.deny: ["Edit(**/.claude/settings*.json)"]`**: agents cannot edit Claude Code's settings files with the editing tools. A shell command can still write them; Owlid's own rules escalate writes to agent and Owlid configuration (`owlid.tamper`), and a deny rule always wins over a hook's allow.
- **`managed-mcp.json`** with only the `owlid` gateway: "users can't use the servers in `.mcp.json` and `~/.claude.json` files or in plugins" and cannot add servers with `--mcp-config` ([managed MCP](https://code.claude.com/docs/en/managed-mcp.md)). Agents reach company tools (the hub catalog) and personal servers (`~/.owlid/mcp.yaml`) only through Owlid's gateway, where every call is decided by policy and every tool definition is pinned. If you prefer to let users keep their own servers, use `managedMcpServers` and `deniedMcpServers` instead; `serverName` matching "is not a security control".

## OpenAI Codex CLI

Codex has enforced requirements that users cannot override: `/etc/codex/requirements.toml` (macOS, Linux) or `%ProgramData%\OpenAI\Codex\requirements.toml` (Windows), or cloud-managed requirements for ChatGPT Business and Enterprise. They include an approved list of MCP servers and a setting that pins managed hooks ([managed configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md)). Use them to keep Owlid's hook (installed by `owlid init codex`) and the `owlid` MCP server in place. Only a summary of that page was verified; check the exact keys against your Codex version. Codex also asks each user to trust new hooks once (`/hooks`).

## Cursor

Cursor offers team-level hooks, but we could not verify from its documentation how they are enforced. Install Owlid's hooks with `owlid init cursor` and rely on the hub's coverage findings until that is confirmed.

## Antigravity

`owlid init antigravity` installs the hooks for the user; no managed mechanism is documented that we know of.

## GitHub Copilot

`owlid init copilot` writes `~/.copilot/hooks/owlid.json`, which Copilot CLI, VS Code agent mode and the Copilot app all read. A repository can switch user hooks off with `disableAllHooks` in `.github/copilot/settings.json`, so for enforcement use Copilot's policy hooks instead: `owlid init copilot --managed` prints the file for `C:\ProgramData\GitHub\Copilot\policy.d\` (Windows) or `/etc/github-copilot/policy.d/` (macOS and Linux, owned by root). Policy hooks load first and keep running when a repository disables hooks. With enterprise-managed settings, `allowManagedHooksOnly` limits hooks to managed ones. The cloud coding agent runs on GitHub's runners, outside Owlid.

## On the hub

- **Roles set the floor.** A linked machine never runs a profile more permissive than its owner's role in the admin-signed roster (`owlid profile use admin` is refused for a junior), and the hub refuses self-approvals the role's profile routes elsewhere.
- **Silence is a finding.** A device that stops reporting for more than 72 hours raises "Device stopped reporting" on the Security page.
- **Everything is evidence.** Each device's audit log is hash-chained and signed, its chain heads are escrowed on the hub, and `owlid audit export` / `owlid audit verify-export` let an auditor check any period offline.

## The limit

Managed settings stop a developer from changing Claude Code's behavior through its own settings, not an administrator of the machine from editing the managed files themselves ("a local administrator can edit the managed source"). For machines where developers are administrators, enforcement is accountability: the bypass is visible on the hub, not prevented on the laptop.
