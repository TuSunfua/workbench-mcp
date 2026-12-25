# Architecture

One binary, one process, one owner. Rust 2021 (MSRV 1.88), tokio and axum; the MCP and OAuth layers are hand-written to stay small and auditable.

## Request flow

```
HTTP ─> server::guard_layer ─> /mcp ─> mcp (JSON-RPC) ─> tools::call(Caller) ─> ToolCtx ─> tool ─> ws.guard / ws.policy
         Host/Origin check,     │        token → grant,         │
         kill switch, headers   │        session → workspace    ├─ file tools: blocking pool, max_concurrent_tools
                                └─> oauth (/authorize,      └─ run_command/read_output: async, command slots
                                    /token, /register, metadata)
```

## Modules

| Module | Role |
|---|---|
| `main.rs` | CLI: `init`, `serve`, `check`, `workspace` (with `workspace <name> project`), `command`, `passwd`, `connectors list\|revoke-all\|<id> [workspace add\|remove\|set \| revoke]`, `lock`, `unlock`, `memory` |
| `admin.rs` | `ConfigDoc`: config edits for the CLI with `toml_edit` (comments kept), validated before an atomic save |
| `ui.rs` | CLI bold/dim (tty only, `NO_COLOR`), plain status lines and `note:`, log format |
| `config.rs` | TOML config, validation, machine-sized limits, command layering |
| `workspace.rs` | `Workspace` (canonical projects with kind, `CommandPolicy`, `PathGuard`, `describe`) and `Workspaces` (a swappable snapshot, reloaded when the config file changes or a project folder appears or goes away) |
| `server.rs` | shared state (`App`), router, icons, guard middleware, security headers, graceful shutdown, `auth.toml` reload on change |
| `mcp.rs` | MCP Streamable HTTP: every `POST /mcp` carries JSON-RPC and gets `application/json` (no SSE). Each request's token yields its grant (401 if none of its workspaces exist any more). `initialize` returns an `Mcp-Session-Id` bound to the connector (token family), which also holds the session's workspace; `DELETE /mcp` ends it. `serverInfo` carries a title and icon. Protocols `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05` |
| `oauth/` | authorization server (`mod.rs`), client and token store with hashed tokens; a connector is a token family with an 8-character id (`store.rs`), owner password and TOTP (`secrets.rs`) |
| `policy/path.rs` | `PathGuard`: confines paths to one workspace's projects, applies the deny list, `check_write`, `check_arg_path` |
| `policy/command.rs` | command allowlist and argument matching |
| `tools/` | tool schemas and dispatch (`mod.rs`), file tools (`fs.rs`), `search.rs`, `outline.rs`, `patch.rs` (`apply_patch`), `fs.rs` also has `file_info`, `fileop.rs`, `exec.rs` (commands), `context.rs` (`agent_context`), `session.rs` (`session_memory`) |
| `memory.rs` | per-connector session books |
| `audit.rs` | JSON-lines audit log, rotated at 10 MiB |
| `ratelimit.rs` | fixed-window rate limits (single user, so global windows suffice) |
| `util.rs` | atomic private writes, randomness, small helpers |

## Workspaces, grants and sessions

- Config: workspaces → projects. Projects are known by path; projects of one workspace never overlap. One folder may sit in several workspaces, each with its own mode and commands. A project whose folder is missing (deleted, drive not mounted) is left out with a warning instead of stopping every workspace, and comes back on its own: the server also reloads when a configured project folder appears or goes away, so mounting a drive needs no config edit or restart.
- `Workspaces` holds an `Arc` snapshot behind a `RwLock`. At most once a second a request, and every 2 s a background tick, checks the config file's mtime; on change it loads and validates the file and swaps the snapshot. A broken file keeps the old snapshot and logs a warning; changes outside workspaces, commands, `[deny]` and `[limits]` are logged as needing a restart. A call keeps the `Arc<Workspace>` it started with; a running job re-checks its rules every second (see Commands).
- Approval: the owner ticks workspaces on `/authorize`; the grant is stored on the code, refresh and access records of that token family as keys `name@id`. The page names its inputs by key too, so a workspace replaced after the page was shown is not granted.

## Workspace lifecycle (`projects.json` in the data dir)

- Each workspace gets a random 8-character id the first time the server sees it; the id stays while the name stays, across restarts. Grants, job owners and session memory books use it.
- Ids people read share one form (`util::new_id`): 8 characters from `a-z2-9` without `l`, `o`. Connectors, MCP sessions, memory books, workspaces and dynamically registered OAuth clients use it. Older ids found in `state.json`, `projects.json` or the memory folder are mapped to new ones by `util::upgrade_id` (a hash, so every process maps them the same way) and the files are rewritten. Clients registered before keep their `client_id`, because the client stores it. Secrets (codes, access and refresh tokens, the approval page id) stay long random tokens.
- Removing a workspace drops its entry; adding one back under the same name, or renaming, gives a new id. Old tokens do not reach the new workspace (the connector approves again), old jobs stop, old notes are not shown. `workspace <name> remove` and `set --rename` also drop the entry from the file, so this holds when the server is down; the background tick makes it hold for hand edits made a few seconds apart.
- The server compares each workspace's projects with what it saw last (at start and on every reload) and records `added`, `removed` and a moved base (relative paths start elsewhere), keeping the last 20 per workspace. This is what agents need to read old notes right:
  - `use_workspace` adds the changes since this caller's last session in the workspace (from session memory; with memory off, the last 14 days). A caller with no earlier session gets none.
  - A session that is already working gets the changes once, in front of its next tool result, with the new paths rule. The MCP session stores the last change number it was told.
- Adding a project to a granted workspace gives the connectors of that workspace access to it; that is what a workspace grant means. Changing the mode takes effect on the next call.
- Request: `mcp::handle` builds a `Caller` (granted workspaces from the current snapshot, session id, the session's workspace if picked). Every session starts with no workspace, even with one granted; only `server_info` and `use_workspace` work until the agent picks; the pick is stored on the MCP session and cannot change (a new session picks again). A pick that is no longer granted is dropped. Picks live in memory, so after a restart the agent picks again.
- `tools::call` then builds `ToolCtx {app, ws, client_id, family, sid}`. Tools only see `ws.guard` and `ws.policy`.
- Tool listing: write tools appear if a granted workspace (or the picked one) is `read_write`; command tools if one allows a program; `use_workspace` always.
- `initialize` instructions are four fixed steps plus the granted workspaces (description, projects with kind and description, programs), so the agent starts without exploring and never guesses whether it must pick.
## Paths

- Projects have no names. `PathGuard` keeps their canonical paths and a base: the deepest folder holding all of them (the project itself when there is one). A relative path is joined to the base; an absolute path is taken as is. Either must land inside a project; for a relative path outside every project with several projects, `PathError::PickProject` lists them (`api/, web/`).
- Output paths are relative to the base (absolute when the base is `/`), so every shown path can be passed back. No project is the default.
- `..` is resolved lexically, then the result is canonicalized and must still be inside a project; for a new path the nearest existing ancestor is canonicalized.
- Deny globs are checked against the requested and the resolved path, both folded (see [security.md](security.md#file-access)). The data dir and config file are always protected.
- `tools::Scope` covers every project of the workspace when a listing or search has no path (with several, the base itself is not a project).

## Commands (`tools/exec.rs`)

- Each `run_command` is a `Job` driven by its own tokio task, holding one command slot (`OwnedSemaphorePermit`) until it ends.
- The call waits `min(wait_secs, command_wait_secs)`, then renders what it has: the full result if the job ended, else a short view and the job id. The job survives a dropped connection.
- `drive` ends a job on exit, timeout, `stop`, the kill switch, or when what allowed it is gone: its connector signed out, its workspace removed, its folder no longer in a project, or its program, arguments or mode no longer allowed. These are checked every second; then the process group is killed and the output pumps get 2 s to drain (grandchildren may keep pipes open).
- A job is owned by the token family and workspace that started it; `read_output` only finds its own.
- `Jobs` keeps every running job and the newest finished ones, within a byte cap; the oldest finished jobs are dropped first.
- The `GroupGuard` drops before the `Child`, so the leader is not yet reaped and its group id cannot be reused when the group is killed.
- Output is cleaned of terminal escapes and carriage-return redraws (progress bars) before it is shown or paged. Long output is shown as head + tail; `read_output` pages the rest, and with no id lists the family's recent jobs.

## `apply_patch`

An agent that edits in its own sandbox only needs to send what changed. A diff is a fraction of the tokens of whole-file writes, and its context lines double as a conflict check: if the owner changed those lines meanwhile, the hunk no longer matches and nothing is written. `expect_sha256` adds an exact check per file. Renames (`rename from`/`rename to`) cost a few lines. All writes happen after every hunk has matched; on a write failure, what was written is undone.

## `file_op`

Every path passes the guard on both sides, and so does every entry inside a folder that is moved, copied or deleted, so a tree holding a hidden secret or `.git` internals is refused as a whole. Nothing is replaced unless `overwrite` (files only). A move is one rename(2); a folder copy is built aside and renamed into place; a folder delete is renamed aside first, so each change appears at once.

## `outline`

Line-based patterns per language: fast, no parser per language, good enough to navigate. `search` covers the rest.

## Session memory (`memory.rs`)

- **Isolated:** the server picks the book from the OAuth token (per connector, or per agent profile with `scope = "agent"`) and the session's workspace id, never the agent.
- **Stable paths:** paths are stored absolute and shown relative to today's base, so a project added or removed later does not make old notes point elsewhere; a path no longer in a project is shown absolute.
- **Small:** a session is a title, a short summary, open items and file paths. No transcripts, no file contents. Recall is one line per session.
- **Safe:** text is length-capped, control characters stripped and secrets redacted before storing; files are 0600 in a 0700 folder; old sessions are pruned.
- No in-memory cache: every change reads, edits and atomically rewrites the book under one lock, so `workbench-mcp memory clear` works while the server runs. Reads are recorded at most once a minute to avoid an fsync per read.

## Credentials

`auth.toml` (Argon2id hash, TOTP secret) never leaves the machine and is only typed into the server's own approval page. The server reloads it when its mtime changes, so `passwd` needs no restart; an invalid file keeps the previous login.
