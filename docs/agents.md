# Agents

## Connecting

**claude.ai / Claude Duet**
1. **Settings → Connectors** (Claude Duet: **Settings → Plugins**) → **Add custom connector**.
2. URL: `https://mcp.your-domain.com/mcp`. Leave the OAuth client ID and secret empty.
3. **Connect** → the server's "Connect to workbench-mcp" page opens → enter your password and TOTP code → **Approve**.

**Claude Code**

```bash
claude mcp add --transport http workbench https://mcp.your-domain.com/mcp
```

Then run `/mcp` in Claude Code to sign in.

**Other agents** (Codex, Gemini CLI, Cursor, VS Code…): add an HTTP MCP server with the same URL. Agents on your computer use a `localhost` redirect and work at once. A web agent with its own callback needs that exact URL in `[oauth] allowed_redirect_uris`.

Only redirects in `allowed_redirect_uris` (default: claude.ai's callback) or `localhost` (if `allow_loopback_redirects = true`, the default) can receive an authorization code, and you still approve each connection. A client's name is self-asserted. Any program on the agent's computer can listen on a `localhost` port, so the approval page warns you: only approve when you just started the connection yourself.

## Tools

| Tool | What it does | In read_only |
|---|---|---|
| `server_info` | workspaces, mode, allowed commands, limits | ✓ |
| `agent_context` | the connected agent's instruction files (CLAUDE.md, AGENTS.md, rules, skills, memory) | ✓ |
| `session_memory` | the connector's notes on its past sessions: `recall`, `get`, `save`, `forget` | ✓ |
| `list_dir` | compact tree with `depth`, `max_entries` | ✓ |
| `outline` | functions, types, headings… with line numbers, for a file or a folder | ✓ |
| `read_file` | a line range (`offset`/`limit`) as `N\|text`; the header has a `sha256` | ✓ |
| `search` | regex or literal, `glob`, `context`, `files_only` | ✓ |
| `find_files` | paths by glob | ✓ |
| `hash_files` | sha256 and size of many files, to compare a copy edited elsewhere | ✓ |
| `run_command` | run an allowlisted program; long commands keep running in the background | ✓ (`read_only = true` rules) |
| `read_output` | wait for, stop or page a command's output | ✓ |
| `edit_file` | replace one or more exact strings, atomically; `expect_sha256` refuses a changed file | ✗ |
| `apply_patch` | apply a multi-file unified diff (create, edit, delete, rename), all or nothing, `dry_run` | ✗ |
| `write_file` | create a file; overwrite only with `overwrite=true` | ✗ |
| `file_op` | `move` (rename), `copy`, `delete`, `mkdir` for files and folders | ✗ |

Tool descriptions and instructions are in English and kept as short as possible, because the agent receives them every turn: `tools/list` is about 7 KB for 15 tools and the instructions 0.5 KB. An e2e test enforces this budget.

## Several workspaces

Every workspace is treated the same; none is the default.
- `@name/some/path` picks a workspace; an absolute path belongs to the workspace that contains it.
- A relative path (`src/main.rs`) goes to the one workspace that has it; a new file goes to the one that has its parent folder. If several fit, or none, the server returns an error listing `@a/, @b/` so the agent picks.
- `list_dir`, `search`, `find_files`, `outline` and `agent_context` cover every workspace when no path is given.
- With several workspaces every result is shown as `@name/...`, so the agent can pass it back unchanged. With one, paths are shown plain.

## Long and parallel commands

- Several commands run at once (one per CPU by default, 4–16); extra ones wait up to 60 s for a slot.
- Each `run_command` call waits up to `command_wait_secs` (50 s). A command that finishes sooner returns its result. A longer one returns the output so far and an `id`, and **keeps running**.
- `read_output id=N` waits again (up to 50 s per call) and returns the result; `stop=true` stops the command; `offset`/`limit` page the output.
- Why: Cloudflare cuts a response after 100 s and many MCP clients give up after 60 s. A command now runs until it ends or hits `timeout_secs` (default 300 s, max 3600 s), even if the connection drops.
- While it waits, the agent can call other tools if its client sends calls in parallel.

## When an agent may not run a command

A program not in the allowlist, a wrong subcommand or a blocked argument returns an error telling the agent not to work around it and, if it really must run, to ask you to run **one command with one line on why**. You decide; add a `[[command]]` rule if the agent should run it itself next time.

## Renaming, moving, deleting

- `apply_patch` understands `rename from`/`rename to` from `git diff -M`: a pure rename costs a few lines, a rename with edits adds hunks as usual, still all or nothing. Folders left empty are removed, like git.
- `file_op` checks both source and target against the workspaces and the deny list; a folder holding `.env`, keys or `.git` is refused as a whole; a workspace root cannot be moved or deleted.
- Nothing is replaced silently: an existing target is an error unless `overwrite=true` and both are files. Deleting a non-empty folder needs `recursive=true`.
- Atomic: a move is one non-replacing rename (`RENAME_NOREPLACE`); a folder copy is built aside and renamed into place; a folder delete is renamed aside first.
- Symlinks: move and delete act on the link itself; copy skips symlinks and reports how many; copies drop setuid/setgid bits; special files (FIFOs, devices) are not copied.

## Edit elsewhere, write once (`apply_patch`)

The most efficient flow when the agent has its own machine (the claude.ai or Claude Duet sandbox, Claude Code in the cloud…):

1. Ask for `git rev-parse HEAD` and `git diff HEAD` to learn the state of your machine.
2. Clone the repo in the sandbox, check out that commit and apply `git diff HEAD`. Without a clone, read the files to change with `read_file` (the header has a `sha256`).
3. Edit, build and test in the sandbox without touching your machine.
4. Send one `git diff` through `apply_patch` (optionally `dry_run` first, with `expect_sha256`).

Only the change crosses the connection, build errors happen in the sandbox, and the diff's context lines double as a conflict check: if you changed those lines meanwhile, the hunk does not match and no file is written. For a small edit to one file, `edit_file` is shorter.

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

- The profile is picked from the connecting app (OAuth client name, `clientInfo.name` at `initialize`, redirect host: claude.ai → `claude`); the agent can pass `agent="codex"` to override.
- Files without `*` (like `CLAUDE.md`) are looked up in every folder from the root down to the agent's `path`; `path="services/api"` also returns `services/api/CLAUDE.md`.
- Memory files and rules are returned in full; skills, agents, commands and `@import`ed files are listed with a one-line description and loaded with `file="..."`.
- Add agents or change profiles under `[context.profiles.<name>]` (see `config.example.toml`).

Never returned: only `.md`, `.mdc` and `.cursorrules`-style files matching the profile's globs, so `~/.claude/.credentials.json`, `settings.json` (may hold env, secrets and hooks), `~/.claude.json`, history, `*.jsonl` transcripts, `~/.codex/auth.json` and `~/.gemini/oauth_creds.json` stay out. Files inside workspaces still go through the deny list. Secret-looking strings (`sk-ant-…`, `ghp_…`, `AKIA…`, private keys, `password: …`) are redacted as an extra layer; do not keep secrets in instruction files.

## Session memory (`session_memory`)

On `initialize` the server hands out an `Mcp-Session-Id` bound to the OAuth client, and groups the session's tool calls:

- **Recorded by the server:** files changed through `edit_file`, `write_file`, `apply_patch` and `file_op` (paths and counts only), commands like `cargo test` (program and subcommand, no arguments), the number of calls. A read-only session records nothing.
- **Written by the agent:** at the end, `session_memory(action="save", title, summary, open, files)`: title ≤120 characters, summary ≤2000 (goal, changes, decisions), open items, main files.
- **Next session:** `session_memory()` returns one line per session plus open items within ~1800 characters (`recall_chars`); `path=` filters by folder; `action="get", id=N` gives details.

It saves tokens because it keeps no transcripts or file contents, only the agent's own summary, and recall is a compact list.

Safety:
- **Isolated:** the server picks the book from the OAuth token; an agent cannot choose another connector's book. A session id sent with another client's token gets `404`. `scope = "client"` (default) gives each connector its own book; `scope = "agent"` lets apps with the same profile (e.g. Claude Code and claude.ai) share one.
- **No secrets:** length caps, control characters stripped, secret-looking strings redacted; file contents and command arguments are never stored.
- **Private storage:** `data_dir/memory/<hash>.json`, mode 0600 in a 0700 folder, named by hash, inside the data dir that file tools cannot reach.
- **Bounded:** at most 50 sessions per book; sessions untouched for 90 days are removed (`[memory]`).
- **Under your control:** `workbench-mcp memory list|show|clear` (works while the server runs); the agent can delete with `action="forget"`. `logout` does not clear memory.
- Notes are text written by the agent, which is reminded to verify the code before trusting them. An agent hit by prompt injection could write misleading notes for its own later sessions; check `memory show` if something looks off.
- It works in `read_only` mode, since it only writes to the server's data dir. Disable with `[memory] enabled = false`.
