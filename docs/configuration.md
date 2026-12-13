# Configuration

File: `~/.config/workbench-mcp/config.toml` (or `-c`, or `WORKBENCH_MCP_CONFIG`). Every option is shown in [`config.example.toml`](../config.example.toml). Edit it with the CLI (below) or by hand. A running server reloads workspaces, commands, `[deny]` and `[limits]` within a second of the file changing; other sections need a restart, and the log says so. An invalid file is ignored with a warning and the running config stays. No secret goes in this file.

| Section | Purpose |
|---|---|
| `[server]` | `public_url`, `bind` (default `127.0.0.1:8787`), `data_dir`, `allowed_origins` (default `["https://claude.ai"]`) |
| `[[workspace]]` | `name`, `description`, `mode`, `projects`, `exclude_commands`, `[[workspace.command]]` |
| `[[command]]` | shared command rules, see [commands.md](commands.md) |
| `[limits]` | output, timeouts, command wait, concurrency, memory caps (`0` = sized from the machine) |
| `[deny]` | `extra`: more globs file tools never read or write |
| `[oauth]` | allowed redirects, token lifetimes, login lockout |
| `[context]` | instruction-file profiles per agent (`agent_context`) |
| `[memory]` | enable and size `session_memory` |

## URLs

`public_url` is the tunnel hostname, e.g. `https://workbench.example.com`. The server serves:

| Path | For |
|---|---|
| `/mcp` | the MCP endpoint: the connector URL agents add |
| `/healthz` | liveness, prints `ok` |
| `/` | a short page saying what this is, with the icons linked |
| `/icon.png`, `/favicon.ico`, `/favicon.png`, `/apple-touch-icon.png`, `/logo.png` | the icon for the connector (`serverInfo.icons`, `logo_uri` in the OAuth metadata) and the approval page |
| `/authorize`, `/token`, `/register` | OAuth |
| `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` | OAuth discovery |

`allowed_origins` lists browser origins besides `public_url` that may call the server (hosted agents whose browser talks to it). Bare origins only.

## Workspaces and projects

```toml
[[workspace]]
name = "personal"            # a letter, then a-z, digits, - _ ; unique, at most 40
description = "Side projects" # optional, at most 200 chars; shown to agents
mode = "read_write"          # optional; default read_only
projects = [                 # optional; folders, known by their path
  "~/code/api",
  { path = "~/code/web", description = "Next.js storefront" },
]
exclude_commands = ["cargo"] # optional

[[workspace.command]]        # optional, see commands.md
program = "make"
subcommands = ["test"]
```

- Workspace names are ASCII: a letter, then letters, digits, `-`, `_`; no spaces; unique ignoring case. `add`, `list` and `help` are reserved.
- A project is a folder agents may work in, known by its path: absolute (or `~`), never `/`. It has no name. The same folder may be in several workspaces (for example read-write in one, read-only in another).
- Projects of one workspace may not overlap (one inside another). A workspace may have no projects yet.
- Agents use paths relative to the workspace's base: the deepest folder holding all its projects (`~/code` for the example above; with one project, the project itself). Absolute paths work too. A path outside every project is refused, even inside the base.
- A connector gets the workspaces ticked when the owner approved it. With only one workspace, it is granted without asking. Change it later without a new login: `workbench-mcp connectors <id> workspace add|remove|set <name>…` applies at once; a session in a removed workspace must pick again, and its running commands stop.
- Each agent session works in one workspace. The agent's first call is always `use_workspace`, even with one granted, and the pick holds until the session ends. Agents see the workspace's description, its projects (with what they hold, such as `ts,python,docker`, found a few folders deep and ignoring dependency, build and cache folders, most files first; and their description) and the programs they may run, so they need not explore first.
- Session memory is kept per workspace.

## Editing from the CLI

Each command validates the whole file before saving and keeps comments and layout. A running server picks the change up.

| Command | Does |
|---|---|
| `workbench-mcp workspace list` | workspaces, projects, programs |
| `workspace add <name> [--mode rw] [--description …] [--project PATH]…` | new workspace; projects now or later |
| `workspace <name>` | show it, with each program's subcommands |
| `workspace <name> set [--mode] [--description ""] [--rename NEW]` | change it; connectors granted the old name must reconnect after a rename |
| `workspace <name> remove` | remove it |
| `workspace <name> project add <path> [--description …]` | add a folder |
| `workspace <name> project set <path> --description …` (`""` clears), `workspace <name> project remove <path>` | change or remove; removing never touches the folder, and works after the folder is gone |
| `command add <program> [-w ws] [--sub a,b] [--deny ARG] [--read-only] [--timeout S] [--env K=V] [--pass-env NAME] [--path]` | allow a program in one workspace, or in all without `-w`; replaces a rule for the same program there |
| `command remove <program> [-w ws]` | stop allowing it there; if shared or standard rules still allow it in that workspace, adds it to `exclude_commands` |

`--mode` takes `read_only`/`ro` or `read_write`/`rw`.

## Limits

Defaults target a developer workstation: agents rarely need to page, retry or get refused, while hard caps (memory, disk, time) still stop a runaway. `0` means sized from the machine's CPUs and RAM (cgroup limits included); `workbench-mcp check` prints the values in use.

| Limit | Default | Example: 4 CPUs, 16 GB |
|---|---|---|
| Output per tool call (`max_output_chars`) | 40 000 characters (~10k tokens) | |
| `read_file` | 1 000 lines when unspecified, at most 5 000 | |
| Read/search file, write, request body | 16 MB, 8 MB, 24 MB | |
| Tool calls per minute | 600 (`0` = no limit) | |
| Command timeout | 300 s, at most 3 600 s | |
| Wait per call (`command_wait_secs`) | 50 s, then the command continues in the background | |
| Parallel commands | 1 per CPU, 4–16; extra wait up to 60 s | 4 |
| Parallel file tools | 4 per CPU, 16–64; extra queue | 16 |
| Concurrent HTTP requests | 2 × (tools + commands) + 16; extra wait 10 s, then 503 | 56 |
| Runtime threads | 1 per CPU, 2–8 (blocking pool = tools + 16) | 4 |
| Command output store (`output_store_bytes`) | RAM/128, 64–256 MB; running jobs and the last 32 finished | 128 MB |
| Output kept per stream (`capture_bytes`) | 8 MB | |
| `search` / `list_dir` | 60 s per walk, `search` reads at most 4 GB; `list_dir` stops counting at 100 000 entries | |
| Command priority (`command_nice`) | 10 | |
| Command memory (`command_max_memory_mb`) | off (compilers reserve far more virtual memory than they use) | |
| File a command may write (`command_max_file_mb`) | 16 GB | |

Trade-offs: bigger outputs mean fewer calls but more tokens per call (agents can pass `limit`). Queueing instead of refusing costs a short wait but no retry tokens.

Disk: `audit.log` rotates at 10 MB (~20 MB max); `state.json` keeps 8 used refresh tokens per connection and 10 connections per client; session memory is written only on change.
