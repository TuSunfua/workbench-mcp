# Architecture

One binary, one process, one owner. Rust 2021 (MSRV 1.88), tokio and axum; the MCP and OAuth layers are hand-written to stay small and auditable.

## Request flow

```
HTTP ─> server::guard_layer ─> /mcp ─> mcp (JSON-RPC) ─> tools::call(ToolCtx) ─> tool ─> View.guard / workspace policy
         Host/Origin check,     │        token → grant,     │
         kill switch, headers   │        View, session id   ├─ file tools: blocking pool, max_concurrent_tools
                                └─> oauth (/authorize,      └─ run_command/read_output: async, command slots
                                    /token, /register, metadata)
```

## Modules

| Module | Role |
|---|---|
| `main.rs` | CLI: `init`, `serve`, `check`, `passwd`, `connectors list\|revoke`, `lock`, `unlock`, `memory` |
| `config.rs` | TOML config, validation, machine-sized limits, command layering, the starter config |
| `workspace.rs` | `Workspaces` (all configured, canonical projects, per-workspace `CommandPolicy`) and `View` (one grant) |
| `server.rs` | shared state (`App`), router, guard middleware, security headers, graceful shutdown, `auth.toml` reload on change |
| `mcp.rs` | MCP Streamable HTTP: every `POST /mcp` carries JSON-RPC and gets `application/json` (no SSE). each request's token yields its grant and `View` (401 if none of its workspaces exist any more); `initialize` returns an `Mcp-Session-Id` bound to the OAuth client; `DELETE /mcp` ends it. Protocols `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05` |
| `oauth/` | authorization server (`mod.rs`), client and token store with hashed tokens (`store.rs`), owner password and TOTP (`secrets.rs`) |
| `policy/path.rs` | `PathGuard`: confines paths to a view's projects, applies the deny list, `check_write`, `check_arg_path` |
| `policy/command.rs` | command allowlist and argument matching |
| `tools/` | tool schemas and dispatch (`mod.rs`), file tools (`fs.rs`), `search.rs`, `outline.rs`, `patch.rs` (`apply_patch`), `fs.rs` also has `file_info`, `fileop.rs`, `exec.rs` (commands), `context.rs` (`agent_context`), `session.rs` (`session_memory`) |
| `memory.rs` | per-connector session books |
| `audit.rs` | JSON-lines audit log, rotated at 10 MiB |
| `ratelimit.rs` | fixed-window rate limits (single user, so global windows suffice) |
| `util.rs` | atomic private writes, randomness, small helpers |

## Workspaces, grants and views

- Config: workspaces → projects. Project names are unique globally; projects never overlap, so a path has one project and one workspace.
- Approval: the owner ticks workspaces on `/authorize`; the grant (names) is stored on the code, refresh and access records of that token family. Tokens without a grant (from before workspaces) cannot refresh; the agent reconnects.
- Request: `mcp::handle` turns the token's grant into an `Arc<View>` via `Workspaces::view` (cached per sorted name list) and builds `ToolCtx {app, view, client_id, family, sid}`. Tools only ever see `view.guard`.
- `PathGuard` roots are the view's projects, each tagged with its workspace index. `check_write(root)` refuses read-only workspaces; `check_arg_path(cwd, arg)` keeps command arguments in the cwd's workspace.
- `run_command`: resolve `cwd` → its workspace → that workspace's `CommandPolicy` and mode → argument paths. One allowlist per workspace, built by `config::effective_commands` (standard set, shared rules, workspace rules; later layers replace a program's rules; then `exclude_commands`).
- Tool listing: write tools appear if any granted workspace is `read_write`; command tools if any allows a program.
- No tool switches workspace: a connector uses all granted workspaces at once and the path says which.

## Paths

- `@name/...` picks a project; an absolute path must already be inside one.
- No project is the default. With one, a relative path is under it. With several, it goes to the one where it exists (for a new path, the deepest existing ancestor); otherwise `PathError::PickRoot` lists the names.
- `..` is resolved lexically, then the result is canonicalized and must still be inside a project; for a new path the nearest existing ancestor is canonicalized.
- Deny globs are checked against the requested and the resolved path. The data dir and config file are always protected.
- `tools::Scope` covers every project of the view when a listing or search has no path. With several projects, output paths are `@name/rel`.

## Commands (`tools/exec.rs`)

- Each `run_command` is a `Job` driven by its own tokio task, holding one command slot (`OwnedSemaphorePermit`) until it ends.
- The call waits `min(wait_secs, command_wait_secs)`, then renders what it has: the full result if the job ended, else a short view and the job id. The job survives a dropped connection.
- `drive` ends a job on exit, timeout, `stop`, or the kill switch (checked every second), then kills the process group and gives the output pumps 2 s to drain (grandchildren may keep pipes open).
- A job is owned by the token family that started it; `read_output` only finds its own.
- `Jobs` keeps every running job and the newest finished ones, within a byte cap; the oldest finished jobs are dropped first.
- The `GroupGuard` drops before the `Child`, so the leader is not yet reaped and its group id cannot be reused when the group is killed.
- Long output is shown as head + tail; `read_output` pages the rest.

## `apply_patch`

An agent that edits in its own sandbox only needs to send what changed. A diff is a fraction of the tokens of whole-file writes, and its context lines double as a conflict check: if the owner changed those lines meanwhile, the hunk no longer matches and nothing is written. `expect_sha256` adds an exact check per file. Renames (`rename from`/`rename to`) cost a few lines. All writes happen after every hunk has matched; on a write failure, what was written is undone.

## `file_op`

Every path passes the guard on both sides, and so does every entry inside a folder that is moved, copied or deleted, so a tree holding a hidden secret or `.git` internals is refused as a whole. Nothing is replaced unless `overwrite` (files only). A move is one rename(2); a folder copy is built aside and renamed into place; a folder delete is renamed aside first, so each change appears at once.

## `outline`

Line-based patterns per language: fast, no parser per language, good enough to navigate. `search` covers the rest.

## Session memory (`memory.rs`)

- **Isolated:** the server picks the book from the OAuth token (per client, or per agent profile with `scope = "agent"`), never the agent.
- **Small:** a session is a title, a short summary, open items and file paths. No transcripts, no file contents. Recall is one line per session.
- **Safe:** text is length-capped, control characters stripped and secrets redacted before storing; files are 0600 in a 0700 folder; old sessions are pruned.
- No in-memory cache: every change reads, edits and atomically rewrites the book under one lock, so `workbench-mcp memory clear` works while the server runs. Reads are recorded at most once a minute to avoid an fsync per read.

## Credentials

`auth.toml` (Argon2id hash, TOTP secret) never leaves the machine and is only typed into the server's own approval page. The server reloads it when its mtime changes, so `passwd` needs no restart; an invalid file keeps the previous login.
