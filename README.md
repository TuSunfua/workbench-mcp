# workbench-mcp

A Rust MCP server that runs on your own Linux machine and lets AI agents (Claude on claude.ai, Claude Duet and Claude Code, or Codex, Gemini CLI, Cursor, VS Code…) read, search and edit code and run dev commands in folders you allow. It is reached through **Cloudflare Tunnel**, so no port is opened on your machine.

```
Agent ──HTTPS──> Cloudflare ──tunnel──> cloudflared ──> 127.0.0.1:8787 workbench-mcp ──> your code
```

- **Secure:** built-in OAuth 2.1. You approve each connection with your password and a TOTP code on the server's own page. No secret ever passes through a chat.
- **Safe:** every file operation stays inside the workspaces; `..`, escaping symlinks, `.env`, keys and `.git` internals are blocked. Commands run without a shell, from an allowlist, with a timeout, and are killed as a process group. Read-only by default, with a kill switch and an audit log.
- **Token-efficient:** line-range reads, outlines, grouped search, exact-string edits or one diff for many files, head + tail of long output, and short tool descriptions (~7 KB for 15 tools).
- **Fast and small:** ~5 MB binary, ~7 MB RAM when idle.

Linux only (x86_64, ARM64). Docker works anywhere, since the container is Linux.

## Quick start

```bash
cargo build --release && sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
workbench-mcp init --public-url https://mcp.your-domain.com --workspace ~/code
workbench-mcp serve
```

Then route `mcp.your-domain.com` to `http://localhost:8787` with a tunnel ([docs/cloudflare.md](docs/cloudflare.md)) and add the connector `https://mcp.your-domain.com/mcp` ([docs/agents.md](docs/agents.md)).

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/installation.md) | build, first setup, running locally, systemd, Docker |
| [Cloudflare Tunnel](docs/cloudflare.md) | tunnel and route from the dashboard, hardening |
| [Agents](docs/agents.md) | connecting agents, the tools, workspaces, long commands |
| [Configuration](docs/configuration.md) | `config.toml` sections and limits |
| [Security](docs/security.md) | security design and threat model |
| [Architecture](docs/architecture.md) | modules, request flow, design decisions |
| [Conventions](docs/conventions.md) | rules for changing this code |

## Commands

| Command | What it does |
|---|---|
| `workbench-mcp init` | first setup: write the config (`--public-url`, `--workspace`), set password and TOTP |
| `workbench-mcp serve` | run the server in the foreground |
| `workbench-mcp check` | validate the config; print the connector URL, workspaces, commands, limits, lock state |
| `workbench-mcp passwd` | new password and TOTP secret; a running server uses them at the next login |
| `workbench-mcp logout` | sign out every agent (revoke all tokens) |
| `workbench-mcp lock` | kill switch: refuse every request and stop running commands |
| `workbench-mcp unlock` | turn the kill switch off |
| `workbench-mcp memory list` | per-connector session memory; also `memory show <id>`, `memory clear <id>` or `--all` |

Common option: `-c, --config <file>` (or `WORKBENCH_MCP_CONFIG`). `init` and `passwd` accept `--password-stdin` and `--no-totp` (not recommended). Every command has `--help`.

Password or phone lost: `workbench-mcp passwd`, then `workbench-mcp logout`. An agent doing something odd: `workbench-mcp lock`, read `audit.log`, then `unlock`.

## Tools

`server_info`, `agent_context`, `session_memory`, `list_dir`, `outline`, `read_file`, `search`, `find_files`, `hash_files`, `run_command`, `read_output`, `edit_file`, `apply_patch`, `write_file`, `file_op`. The last four need `mode = "read_write"`. Details in [docs/agents.md](docs/agents.md).

## Development

```bash
cargo test                                   # 52 unit + 11 e2e
cargo clippy --all-targets -- -D warnings
cargo fmt
```

CI runs fmt, clippy and the tests on every push. Read [docs/conventions.md](docs/conventions.md) before changing code.
