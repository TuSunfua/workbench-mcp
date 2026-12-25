# workbench-mcp

A Rust MCP server that runs on your own Linux or macOS machine and lets AI agents read, search and edit code and run dev commands in folders you allow. Any MCP client with OAuth works (Claude, Codex, Gemini CLI, Cursor, VS Code…); Claude is the best tested. It is reached through **Cloudflare Tunnel**, so no port is opened on your machine.

```
Agent ──HTTPS──> Cloudflare ──tunnel──> cloudflared ──> 127.0.0.1:8787 workbench-mcp ──> your projects
```

- **Secure:** built-in OAuth 2.1. You approve each connection with your password and a TOTP code on the server's own page, and pick which workspaces it may use. No secret ever passes through a chat.
- **Safe:** file tools stay inside the granted projects; `..`, escaping symlinks, `.env`, keys and `.git` internals are blocked. Commands run without a shell, from a per-workspace allowlist, with a timeout. Read-only by default, with a kill switch and an audit log.
- **Token-efficient:** line-range reads, outlines, grouped search, exact-string edits or one diff for many files, head + tail of long output, short tool descriptions (under 7 KB for 15 tools), terminal noise stripped from command output.
- **Fast and small:** ~5 MB binary, ~7 MB RAM when idle.

Linux and macOS (x86_64, ARM64). Docker works anywhere.

## Quick start

```bash
cargo build --release && sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
workbench-mcp init --public-url https://workbench.your-domain.com
workbench-mcp workspace add personal --mode read_write
workbench-mcp workspace personal project add ~/code/api
workbench-mcp serve
```

1. Route `workbench.your-domain.com` to `http://localhost:8787` with a tunnel ([docs/cloudflare.md](docs/cloudflare.md)).
2. Add the connector **`https://workbench.your-domain.com/mcp`** in your agent ([docs/agents.md](docs/agents.md#connecting)).
3. Approve it with your password and TOTP code.

## Workspaces and projects

A **project** is a folder an agent may work in. A **workspace** groups projects with one mode (`read_only` / `read_write`), one command allowlist and a short description. When you approve a connector you tick the workspaces it may use; it never sees the others. Each agent session then works in **one** workspace, fixed for the session and picked by the agent's first call (`use_workspace`), whether one workspace is granted or several. You name each workspace (a letter, then `a-z`, digits, `-`, `_`; unique); a project has no name, only its path. Agents use paths relative to the deepest folder that holds all of the workspace's projects (with one project, the project itself); absolute paths work too. The same folder may be in several workspaces.

```toml
[[workspace]]
name = "personal"
description = "Side projects"
mode = "read_write"
projects = ["~/code/api", { path = "~/code/web", description = "Next.js site" }]

[[workspace]]
name = "client"
projects = ["~/work/app"]
```

Every workspace starts with the standard git rules; add or remove programs per workspace. Edit all of this with `workbench-mcp workspace|command …` instead of the file if you like; a running server applies changes without a restart. Details: [docs/configuration.md](docs/configuration.md), [docs/commands.md](docs/commands.md).

## Commands

| Command | What it does |
|---|---|
| `workbench-mcp init` | first setup: write the config with `--public-url`, set password and TOTP; no workspace yet |
| `workbench-mcp serve` | run the server in the foreground |
| `workbench-mcp check` | validate the config; print the connector URL, workspaces, commands, limits |
| `workbench-mcp workspace …` | `list`, `add <name>`; then `workspace <name>` shows it, `… set` (mode, description, rename), `… remove` |
| `workbench-mcp workspace <name> project …` | `add <path>`, `set <path> --description`, `remove <path>` |
| `workbench-mcp command …` | `add` / `remove` an allowed program, in one workspace (`-w`) or all |
| `workbench-mcp passwd` | new password and TOTP secret |
| `workbench-mcp connectors …` | `list`, `revoke-all`; then `connectors <id>` (8 characters) shows one, `… revoke` signs it out. Each approval is its own connector, so one app can be connected several times |
| `workbench-mcp connectors <id> workspace …` | `add <name>…`, `remove <name>…`, `set <name>…`: what it may use, at once, no new login |
| `workbench-mcp lock` / `unlock` | kill switch: refuse every request and stop running commands |
| `workbench-mcp memory list` | agents' session notes; also `memory show <id>`, `memory clear <id>` or `--all` |

`-c, --config <file>` (or `WORKBENCH_MCP_CONFIG`) works everywhere; every command has `--help`. Management commands work while the server runs.

Lost your phone or password: `passwd`, then `connectors revoke-all`. An agent doing something odd: `lock`, read `audit.log`, then `unlock`.

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/installation.md) | build, first setup, systemd, launchd (macOS), Docker |
| [Cloudflare Tunnel](docs/cloudflare.md) | tunnel, route, hardening |
| [Agents](docs/agents.md) | connecting agents, the tools, paths, long commands |
| [Configuration](docs/configuration.md) | `config.toml`, workspaces, limits |
| [Commands](docs/commands.md) | command allowlist rules and the standard set |
| [Security](docs/security.md) | design and threat model |
| [Architecture](docs/architecture.md) | modules and request flow |

Contributing (this project is written mostly by AI agents): start with [AGENTS.md](AGENTS.md).
