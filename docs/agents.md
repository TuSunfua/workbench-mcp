# Agents

## Connecting

The connector URL is `<public_url>/mcp`, e.g. `https://workbench.your-domain.com/mcp`. Any MCP client that speaks Streamable HTTP with OAuth 2.1 works; nothing needs a client ID or secret. On connect, the server's "Connect an agent" page opens: tick the workspaces this connector may use, enter your password and TOTP code, **Approve**. Clients that show server icons display the Workbench logo (`serverInfo.icons`).

| Agent | How |
|---|---|
| claude.ai / Claude Duet | Settings → Connectors (Duet: Settings → Plugins) → Add custom connector → the URL |
| Claude Code | `claude mcp add --transport http workbench https://workbench.your-domain.com/mcp`, then `/mcp` to sign in |
| Codex, Gemini CLI, Cursor, VS Code… | add an HTTP MCP server with the URL |

Who may receive an authorization code:
- Redirects in `[oauth] allowed_redirect_uris` (default: claude.ai's callback). A hosted agent with its own callback needs its exact URL added.
- `http://localhost|127.0.0.1:<port>` if `allow_loopback_redirects = true` (default), for agents on your computer.

You still approve every connection. A client's name is self-asserted, and any program on the agent's computer can listen on a `localhost` port, so the page warns you: only approve a connection you just started.

Each approval is its own connector with an 8-character id (`workbench-mcp connectors list`). The same app can be connected several times, e.g. a second Claude Code for a teammate, each with its own workspaces, sessions and notes. To change what a connector may see: `workbench-mcp connectors <id> workspace add|remove|set <name>…`. It applies at once, without a new login.

## One workspace per session

A connector is granted one or more workspaces. Each agent session works in exactly one:

- The same rule holds with one granted workspace or many, so there is no case to reason about. `initialize` instructions give four fixed steps (pick, read the owner's rules and recall, work, save) and list the granted workspaces: description, projects with kind and description, programs it may run. The list is in config order; no workspace or project is marked as preferred.
- The agent's first call is `use_workspace {name}`, picking from the owner's prompt (or asking if it is unclear). Until then every other tool returns the list. The pick is fixed: picking another returns an error, and a new session picks again. This keeps the agent from weighing workspaces or commands on every call.
- After a server restart the agent picks again; a removed or no longer granted workspace must be picked anew.
- When the owner adds or removes projects, relative paths may start somewhere else. `use_workspace` lists the changes since the caller's last session there, and a session already working gets them once in front of its next result, so the agent never reads old notes against a new base without knowing.

## Paths

Inside the workspace, no project is the default.

- Projects have no names; the workspace list shows `in <base>` and each project as a path from it (`api/`, `web/`). The base is the deepest folder holding every project; with one project it is the project.
- Relative paths start at the base; absolute paths work too. A path outside every project is refused; with several projects the error lists them (`api/, web/`). Output paths are shown from the base, so they can be passed back unchanged. This needs no naming scheme to learn and no guessing which project a path belongs to.
- `list_dir`, `search`, `find_files`, `outline` and `agent_context` cover every project when no path is given.
- Writes into a `read_only` workspace fail with `workspace 'x' is read-only`.
- `run_command` uses the workspace's command rules; path arguments must stay in its projects. A refusal says what is allowed (programs, subcommands) and whether the command needs a `read_write` workspace.

## Tools

| Tool | What it does | read_only |
|---|---|---|
| `server_info` | the session's workspace: projects with paths, mode, allowed commands with subcommands; limits | ✓ |
| `use_workspace` | pick the session's workspace; always the first call | ✓ |
| `agent_context` | the connected agent's instruction files (AGENTS.md, CLAUDE.md, rules, skills, memory) | ✓ |
| `session_memory` | this connector's notes on its past sessions in this workspace: `recall`, `get`, `save`, `forget` | ✓ |
| `list_dir` | compact tree with `depth`, `max_entries` | ✓ |
| `find_files` | paths by glob | ✓ |
| `search` | regex or literal in contents, `glob`, `context`, `files_only`; without `context`, matched lines come trimmed and without `--` separators | ✓ |
| `outline` | functions, types, headings… with line numbers, for a file or folder; in a folder outline a `#[cfg(test)]` module is one line with its symbol count | ✓ |
| `read_file` | a line range (`offset`/`limit`) as `N\|text`; header has `sha256` | ✓ |
| `file_info` | sha12, size and mtime for many paths; marks dirs, missing, denied | ✓ |
| `run_command` | run an allowlisted program; long commands continue in the background | ✓ (`read_only` rules) |
| `read_output` | wait for, stop or page a command's output; with no id, list recent commands | ✓ |
| `edit_file` | replace exact strings in one file, atomically; `expect_sha256` | ✗ |
| `apply_patch` | multi-file unified diff (create, edit, delete, rename), all or nothing, `dry_run` | ✗ |
| `write_file` | create a file; overwrite only with `overwrite=true` | ✗ |
| `file_op` | `move`, `copy`, `delete`, `mkdir` for files and folders | ✗ |

Write tools are listed only if the workspace (before a pick: any granted one) is `read_write`; `run_command` and `read_output` only if it allows a program. Descriptions and instructions are English and short because the agent pays for them every turn: `tools/list` under 7 KB, instructions under 0.6 KB, enforced by an e2e test.

Every tool refuses arguments its schema does not name and lists the ones it takes, because a misspelt `limit` silently ignored would turn into a full-file read.

### Why tools that look alike are all kept

Each pair below overlaps a little, but each side is cheaper or safer in its own case. Do not merge them; do not add a third.

| Tools | Use the first when | Use the second when |
|---|---|---|
| `list_dir` vs `find_files` | you need the shape of a folder | you know the name pattern (`**/*.test.ts`) |
| `find_files` vs `search files_only` | the name decides | the contents decide |
| `outline` vs `read_file` | you need where things are | you need the lines themselves |
| `edit_file` vs `apply_patch` | a few exact replacements in one file | many files, renames, or a diff made in a sandbox |
| `write_file` vs `edit_file` | a new file | changing part of an existing one |
| `file_op delete/move` vs `apply_patch` | no content changes | deletes or renames that belong to one atomic change |
| `file_info` vs `read_file` | comparing many files with a copy (sha, size) | reading content |
| `run_command` vs the file tools | building, testing, git | anything the file tools do: they are confined, cheaper and need no allowlist. A `git grep` the owner allowed is fine; it does not replace `search` |

## Long and parallel commands

- Several commands run at once (1 per CPU, 4–16); extra ones wait up to 60 s for a slot.
- A `run_command` call waits up to `command_wait_secs` (50 s). Sooner: the result. Longer: the output so far and an `id`, and the command **keeps running**.
- `read_output id=N` waits again and returns the result; `stop=true` stops it; `offset`/`limit` page the output. `read_output` with no id lists recent commands, so an agent whose call was cut before it saw the id can find it. Only the connection that started a command can read it.
- Output is stripped of colour codes and progress-bar redraws, which cost tokens and carry nothing.
- Why: Cloudflare cuts a response after 100 s and many clients give up after 60 s. A command runs until it ends or hits `timeout_secs` (default 300 s, max 3600 s), even if the connection drops.

## When a command is refused

A program outside the workspace's allowlist, a wrong subcommand or a blocked argument returns an error telling the agent not to work around it and, if it really must run, to ask the owner to run **one command with one line on why**. The owner decides, and adds a rule ([commands.md](commands.md)) if the agent should run it next time.

## Renaming, moving, deleting

- `apply_patch` understands `rename from`/`rename to` from `git diff -M`. Folders left empty are removed, like git.
- `file_op` checks source and target; a folder holding `.env`, keys or `.git` is refused as a whole; a project root cannot be moved or deleted.
- Nothing is replaced silently: an existing target is an error unless `overwrite=true` and both are files. A non-empty folder needs `recursive=true` to delete.
- Atomic: a move is one non-replacing rename; a folder copy is built aside and renamed in; a folder delete is renamed aside first.
- Symlinks: move and delete act on the link; copy skips symlinks and reports how many; special files are not copied.

## Edit elsewhere, write once (`apply_patch`)

The cheapest flow when the agent has its own sandbox:

1. `git rev-parse HEAD` and `git diff HEAD` on the owner's machine.
2. Clone in the sandbox, check out that commit, apply the diff. Without a clone, `read_file` what you will change.
3. Edit, build and test in the sandbox.
4. `file_info` on the touched paths if time passed, then one `apply_patch` (optionally `dry_run`).

Only the change crosses the connection, and the diff's context lines double as a conflict check: if the owner changed those lines meanwhile, nothing is written. For a small edit to one file, `edit_file` is shorter.

## Agent instruction files (`agent_context`)

Each agent reads its instructions from different places, so the server has a **profile** per agent:

| Profile | Home files | Project files |
|---|---|---|
| `claude` | `~/.claude/CLAUDE.md`, `rules/`, `agents/`, `commands/`, `skills/*/SKILL.md`, `output-styles/`, auto-memory `projects/<project>/memory/*.md` | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `.claude/` rules, agents, commands, skills |
| `codex` | `~/.codex/AGENTS.md`, `AGENTS.override.md`, `prompts/*.md` | `AGENTS.override.md`, `AGENTS.md` |
| `gemini` | `~/.gemini/GEMINI.md`, `commands/` | `GEMINI.md`, `AGENTS.md` |
| `cursor` | – | `.cursor/rules/**/*.mdc`, `.cursorrules`, `AGENTS.md` |
| `copilot` | – | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md`, `AGENTS.md` |
| `windsurf` | – | `.windsurf/rules/`, `.windsurfrules`, `AGENTS.md` |
| `generic` | – | `AGENTS.md` (when the agent is not recognized) |

- The profile is picked from the connecting app (OAuth client name, `clientInfo.name` at `initialize`, redirect host); unknown apps get `generic`. The agent can pass `agent="codex"` to override.
- Files without `*` (like `CLAUDE.md`) are looked up in every folder from the root down to the agent's `path`; `path="services/api"` also returns `services/api/CLAUDE.md`.
- Memory files, rules and the files they `@import` are returned in full while they fit the output budget, so a `CLAUDE.md` that is only `@AGENTS.md` costs no second call; a file made only of imports is left out once everything it imports is shown. Other profiles are named only when nothing was found. Skills, agents, commands and whatever did not fit are listed with a one-line description and loaded with `file="..."`.
- Add agents or change profiles under `[context.profiles.<name>]` (see `config.example.toml`).

Never returned: only `.md`, `.mdc` and `.cursorrules`-style files matching the profile's globs, so `~/.claude/.credentials.json`, `settings.json` (may hold env, secrets and hooks), `~/.claude.json`, history, `*.jsonl` transcripts, `~/.codex/auth.json` and `~/.gemini/oauth_creds.json` stay out. Files inside projects still go through the deny list. Secret-looking strings (`sk-ant-…`, `ghp_…`, `AKIA…`, private keys, `password: …`) are redacted as an extra layer; do not keep secrets in instruction files.

## Session memory (`session_memory`)

On `initialize` the server hands out an `Mcp-Session-Id` bound to the connector, and groups the session's tool calls:

- **Recorded by the server:** files changed through `edit_file`, `write_file`, `apply_patch` and `file_op` (paths and counts only), commands like `cargo test` (program and subcommand, no arguments), the number of calls. A read-only session records nothing.
- **Written by the agent:** at the end, `session_memory(action="save", title, summary, open, files)`: title ≤120 characters, summary ≤2000 (goal, changes, decisions), open items, main files.
- **Next session:** `session_memory()` returns one line per session plus open items within ~1800 characters (`recall_chars`); `path=` filters by folder; `action="get", id=N` gives details. Paths are stored absolute and shown in today's form, so they stay right after projects change.

It saves tokens because it keeps no transcripts or file contents, only the agent's own summary, and recall is a compact list.

Safety:
- **Isolated:** the server picks the book from the OAuth token and the session's workspace; an agent cannot choose another connector's book, and notes from one workspace never show in another. A session id sent with another connector's token gets `404`. `scope = "connector"` (default) gives each connector its own book; `scope = "agent"` lets apps with the same profile (e.g. Claude Code and claude.ai) share one.
- **No secrets:** length caps, control characters stripped, secret-looking strings redacted; file contents and command arguments are never stored.
- **Private storage:** `data_dir/memory/<hash>.json`, mode 0600 in a 0700 folder, named by hash, inside the data dir that file tools cannot reach.
- **Bounded:** at most 50 sessions per book; sessions untouched for 90 days are removed (`[memory]`).
- **Under your control:** `workbench-mcp memory list|show|clear` (works while the server runs); the agent can delete with `action="forget"`. Signing a connector out does not clear memory.
- Notes are text written by the agent, which is reminded to verify the code before trusting them. An agent hit by prompt injection could write misleading notes for its own later sessions; check `memory show` if something looks off.
- It works in `read_only` mode, since it only writes to the server's data dir. Disable with `[memory] enabled = false`.
