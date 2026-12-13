# Configuration

The config lives in `~/.config/workbench-mcp/config.toml` (or `-c`, or `WORKBENCH_MCP_CONFIG`). Every option is explained in [`config.example.toml`](../config.example.toml). After a change, run `workbench-mcp check` and restart the server.

| Section | Purpose |
|---|---|
| `[server]` | `public_url`, `bind` (default `127.0.0.1:8787`), `data_dir`, `mode` (`read_only` / `read_write`) |
| `[[workspace]]` | each folder agents may work in: `name`, `path` |
| `[[command]]` | command allowlist: `program`, `subcommands`, `deny_args`, `value_flags`, `read_only`, `timeout_secs`, `env`, `pass_env` |
| `[limits]` | output, timeouts, command wait, concurrency, memory caps (`0` = sized from the machine) |
| `[deny]` | `extra`: more globs file tools never read or write |
| `[oauth]` | allowed redirects, token lifetimes, login lockout |
| `[context]` | instruction-file profiles per agent |
| `[memory]` | enable and size `session_memory` |

## Limits

Defaults target a developer workstation: agents rarely need to page, retry or get refused, while the hard caps (memory, disk, time) still stop a runaway. `0` means sized from the machine's CPUs and RAM (cgroup limits included); `workbench-mcp check` prints the values in use.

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
| Command priority (`command_nice`) | 10: only yields when the CPU is busy | |
| Command memory (`command_max_memory_mb`) | off (compilers reserve far more virtual memory than they use) | |
| File a command may write (`command_max_file_mb`) | 16 GB | |

Trade-offs: bigger outputs mean fewer calls but more tokens per call (agents can still pass `limit`). Queueing instead of refusing costs a short wait but no retry tokens. A bigger output store keeps more large outputs for `read_output` at the cost of peak RAM.

Disk: `audit.log` rotates at 10 MB (~20 MB max); `state.json` keeps 8 used refresh tokens per connection and 10 connections per client; session memory is written only on change, and file reads are recorded at most once a minute.

Load test (24 parallel searches + 36 commands printing 20 MB each): searches finish in ~0.53 s, peak RAM ~200 MB; idle ~7 MB, 5 threads.
