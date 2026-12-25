# AGENTS.md

Guide for AI agents changing this repository. Humans read `README.md`; everything under `docs/` is written for you: dense, exact, current.

## What this is

A single-binary MCP server (Rust 2021, MSRV 1.88, tokio + axum) that gives remote AI agents confined access to the owner's code: file tools, search, and allowlisted commands. MCP Streamable HTTP and OAuth 2.1 are hand-written. One owner, one process, reached through Cloudflare Tunnel.

## Map

| Path | Read when you touch |
|---|---|
| `src/main.rs` | the CLI |
| `src/config.rs` | config schema, validation, defaults, `STANDARD_COMMANDS_TOML`, starter config |
| `src/workspace.rs` | workspaces, projects, `describe`, live reload |
| `src/admin.rs` | config edits for the CLI (`toml_edit`) |
| `src/ui.rs` | CLI output style (bold/dim only) and log format |
| `src/server.rs` | `AppState`, router, Host/Origin guard, revocation file, shutdown |
| `src/mcp.rs` | JSON-RPC over `/mcp`, sessions and their workspace pick, `INSTRUCTIONS` |
| `src/oauth/` | authorization server, approval page (`mod.rs`), token store (`store.rs`), password + TOTP (`secrets.rs`) |
| `src/policy/path.rs` | `PathGuard`: path resolution, deny list, read-only checks |
| `src/policy/command.rs` | command rules and argument matching |
| `src/tools/` | tool schemas (`mod.rs` `DEFS`) and implementations |
| `tests/e2e.rs` | end-to-end tests through the real router |
| `docs/architecture.md` | how the pieces fit; read before any structural change |
| `docs/agents.md` | the tool set as agents see it, and why each tool exists |
| `docs/commands.md` | command rule fields and the standard set |
| `docs/conventions.md` | code rules (comments, language, budgets) |
| `docs/security.md` | invariants you must not weaken |

## Invariants

- Every file path goes through `PathGuard`; every write also through `check_write`. Every command through the workspace's policy and `check_arg_path`. No shell, no bypass.
- A connector only sees the workspaces granted at approval; a session works in one of them (`ToolCtx.ws`). Never resolve paths against other workspaces inside a tool call.
- Jobs belong to the token family and workspace that started them, and stop when either is gone.
- Grants name a workspace by `name@id`; a removed or renamed workspace never comes back under an old grant.
- No workspace or project is special: no "first", no default.
- Claude is supported best but never assumed: no hardcoded client names, origins or wording outside config defaults and `agent_context` profiles.
- Secrets never reach the agent, the audit log or `state.json` (hashes only).
- Every limit has a cap.

## Adding or changing a tool

1. Ask whether an existing tool can take a parameter instead. Two tools may overlap only when each saves tokens or calls in its own case; write that case in `docs/agents.md`.
2. Add the schema to `DEFS` in `src/tools/mod.rs` (English, as short as possible) and the dispatch in `call`/`sync_call`.
3. Take `&ToolCtx`; resolve paths with `c.ws.guard`.
4. Mark it in `available()` if it writes or runs commands.
5. Add an e2e test; keep `tools/list` under the budget in `tests/e2e.rs`.
6. Update `docs/agents.md` and the tool list in `README.md` if users see it.

## Before you push

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same on Linux and macOS. From Linux, `cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings` checks the macOS code (`rustup target add aarch64-apple-darwin`). Keep comments minimal; put rationale in `docs/`. Everything in the repo is English.
