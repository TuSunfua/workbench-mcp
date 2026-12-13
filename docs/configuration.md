# Configuration

File: `~/.config/workbench-mcp/config.toml` (or `-c`, or `WORKBENCH_MCP_CONFIG`). Every option is shown in [`config.example.toml`](../config.example.toml). After a change, run `workbench-mcp check` and restart the server. No secret goes in this file.

| Section | Purpose |
|---|---|
| `[server]` | `public_url`, `bind` (default `127.0.0.1:8787`), `data_dir`, `mode` (default for workspaces, `read_only`), `allowed_origins` (default `["https://claude.ai"]`) |
| `[[workspace]]` | `name`, `mode`, `projects`, `exclude_commands`, `[[workspace.command]]` |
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
| `/authorize`, `/token`, `/register` | OAuth |
| `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` | OAuth discovery |

`allowed_origins` lists browser origins besides `public_url` that may call the server (hosted agents whose browser talks to it). Bare origins only.

## Workspaces and projects

```toml
[[workspace]]
name = "personal"            # letters, digits, - _ . ; at most 40
mode = "read_write"          # optional; default server.mode
projects = [
  "~/code/api",              # named "api" (last folder)
  { name = "site", path = "~/code/web" },
]
exclude_commands = ["cargo"] # optional

[[workspace.command]]        # optional, see commands.md
program = "make"
subcommands = ["test"]
```

- A project is a folder agents may work in. Paths are absolute (or `~`), never `/`.
- Project names are unique across all workspaces, so `@name/path` is unambiguous everywhere.
- Every workspace needs at least one project.
- A connector gets the workspaces ticked when the owner approved it. With only one workspace, it is granted without asking. Change a grant by revoking the connector (`workbench-mcp connectors revoke <id>`) and connecting again.
- Projects may not overlap (one inside another, in any workspace), so every file has exactly one project and one workspace.
- Old form: `[[workspace]]` entries with only `name` and `path` are read as one workspace named `default` whose projects are those folders. Mixing old and new entries is an error.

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
