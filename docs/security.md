# Security

## Authentication (OAuth 2.1, MCP authorization spec)

- `401` with `WWW-Authenticate: Bearer resource_metadata=…` → RFC 9728 protected resource metadata → RFC 8414 authorization server metadata.
- Dynamic client registration (RFC 7591) and Client ID Metadata Documents (an https `client_id`) only accept redirects in the allowlist or loopback (`http://localhost|127.0.0.1:<any port>`, same path); at most 20 clients and 20 registrations per hour. The server never fetches a metadata document (no outbound network needed); the redirect decides where a code goes. A CIMD client is stored only when you approve it, with the redirect you approved. Removing a redirect from the allowlist later stops its clients from refreshing. Registering grants nothing: every connection still needs your approval.
- Approval page: parameters stay on the server (pending id); with several workspaces the owner ticks which ones the connector may use (at least one; checked before the password so no TOTP code is used up); it shows the client's name (escaped, marked as self-asserted) and the redirect host, and warns for local (loopback) apps. The password is checked with Argon2id; TOTP is RFC 6238 ±1 step, and **each code works once** (a code is only used up when the password is also right, so a mistyped password can be retried with the same code). 5 failures in 15 minutes lock the form. At most 1000 open approval pages; past that the oldest is dropped.
- Codes are single-use, live 60 s, require PKCE S256 (a 43-character base64url challenge), must match `client_id` and `redirect_uri`, check `resource` (RFC 8707) and return `iss` (RFC 9207).
- Access tokens last 1 hour, refresh tokens 30 days and **rotate on every refresh**; reusing an old refresh token revokes the whole family. Tokens are 256-bit random; only their hashes are stored. The workspace grant is stored with the token family and cannot be widened by the agent.
- Headers: `Cache-Control: no-store`, CSP `default-src 'none'` (inline styles and same-origin images only), `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`. Host and Origin are checked on every request; `Origin: null` is always refused. (`no-referrer` would make browsers send `Origin: null` on the approval form.)

## File access

- Every path has `..` resolved lexically, then is canonicalized (symlinks resolved) and must stay inside a project the connector was granted; for a path that does not exist yet, the nearest existing ancestor is canonicalized.
- The deny list (case-insensitive) applies to both the requested and the resolved path, so a symlink cannot reach `.env` under another name: `.env*`, `.git/`, `.ssh/`, `.aws/`, `.kube/`, `.docker/config.json`, `.netrc`, `.npmrc`, `*.pem`, `*.key`, `id_*`, `*.tfstate`, `credentials*`… Add yours in `[deny] extra`.
- macOS opens one file under many spellings, so deny globs and the protected paths compare folded names on every platform (`policy::path::fold`): case, Unicode composition (NFC/NFD), compatibility letters (`.ſsh`), and the invisible characters HFS+ ignores. Paths through `..namedfork` (a file's data under another name) are refused.
- The default deny list also blocks agent state when a project contains your home: `.claude.json`, `.claude/.credentials.json`, `.claude/settings.local.json`, `*.jsonl` under `.claude/` and `.codex/`, `.codex/auth.json`, `.gemini/oauth_creds.json`.
- Writes into a `read_only` workspace are refused by every write tool. A session works in one workspace, fixed at its first pick, and file tools only resolve paths in its projects; a folder shared by two workspaces is read-write only in a session of the read-write one.
- The server's data dir and config file are always off limits. Walkers do not follow symlinks.
- Writes are atomic (temp file + rename, `O_NOFOLLOW`) and keep the old file's mode minus setuid, setgid and sticky bits.
- `read_file` only reads regular files (FIFOs, devices and sockets are refused without hanging) and reads each file once.

## Commands

- Never a shell (no pipes, redirects, `$()`); programs are resolved to absolute paths at startup.
- A rule is a program, an optional first-argument (subcommand) list and `deny_args`. For git: `--output`, `--git-dir`, `--work-tree`, `--no-index`, `--ext-diff`, `--textconv`, `--upload-pack`, `grep -O`, `--no-verify` and `commit -n` are blocked. Git's global options (`-c`, `-C`, `--git-dir`…) only work before the subcommand, which must come first, so they cannot slip in, and `log -c`, `diff -C`, `switch -c`, `commit -C`, `add -n` keep working. `deny_args` matches every spelling git accepts: abbreviations (`--no-veri`), `--opt=value`, attached values and bundles (`-qan`); `value_flags` declares short options that take a value, so `-mnew` reads as `-m new`. `read_only` mode only allows rules with `read_only = true`.
- Command rules are per workspace (built-in git set, shared rules, workspace rules; see [commands.md](commands.md)). The workspace is the session's. Standard git rules: read `status diff log show blame ls-files ls-tree rev-parse rev-list merge-base describe shortlog show-ref for-each-ref cat-file grep`; write `add commit restore switch checkout stash branch mv rm reset tag merge cherry-pick revert`. No `push`, `fetch`, `rebase` or `config`.
- Path-looking arguments (absolute, `~`, containing `..`) must be inside a project of the session's workspace; arguments naming denied files are refused.
- Clean environment (`env_clear`): only `PATH`, `HOME`, `LANG`, a few no-color/no-pager variables, plus the rule's `pass_env` and `env`. Your secret variables do not reach commands.
- stdin closed, own process group. The whole group is killed when the command ends, times out, is stopped with `read_output stop=true`, when you run `workbench-mcp lock`, and on SIGTERM or Ctrl-C. No orphans. A dropped connection (e.g. Cloudflare's 100 s cut) does not stop the command; its result stays available to `read_output`, for the same token family only.
- Commands run at `nice` 10, without core dumps, with each written file capped at 16 GB (`RLIMIT_FSIZE`); `RLIMIT_AS` can be set with `command_max_memory_mb` (macOS does not enforce it).
- Output is capped at 8 MB per stream; the output store has a hard memory cap (see [limits](configuration.md#limits)).
- A refusal tells the agent to hand you one command with one line on why, instead of working around it.

## Threat model

Defended against:
- One connector reaching another's workspaces: paths, commands, jobs and session memory are all scoped by the token's grant or family. A session's workspace is stored server-side against its `Mcp-Session-Id`, which is bound to the connector (one approval), so two connectors of the same app stay apart; an agent cannot switch it. Session ids are short (8 characters) because they are not credentials: every request also needs the connector's bearer token, and an id held by another connector is refused.
- Access outliving the owner's change: grants name a workspace by a random id, so a workspace removed and added back, or renamed, is not reachable with an old token. Signing out a connector, removing its workspace or project, or narrowing a command rule stops its running commands within a second.
- A stranger who knows the URL: without a token they only see public metadata; a token needs the approval page with your password and TOTP.
- A leaked `state.json` or `audit.log`: hashes only, nothing usable.
- An agent (or prompt injection in code or issues it reads) trying to read `~/.ssh`, `.env` or files outside its projects, overwrite files, run `bash -c`, `curl | sh`, `git -c core.pager=…` or `git diff --no-index /etc/passwd`.
- A stolen token: it expires within an hour; a reused refresh token kills its family; `connectors <id> revoke`, `connectors revoke-all`, `connectors <id> workspace remove` and `lock` take effect at once.

Not defended against; weigh these yourself:
- On macOS the launchd service has no sandbox; the systemd unit limits writes to your code folder and the data dir.
- **Allowing a build tool means allowing arbitrary code.** `cargo build` runs `build.rs`, `npm test`/`npm run` run `package.json` scripts, and `make`, `pytest`, `go test`… all run code from the repo as the server's user. A malicious repo (or an agent hit by prompt injection editing `build.rs` in read_write mode) can then read anything that user can, denied files included. If you enable these, run the server as a **dedicated user** or in **Docker** with only the needed repos mounted.
- Git hooks (`.git/hooks/*`) run on `git commit`; your git config (`core.fsmonitor`, textconv…) still applies.
- The deny list covers file tools and command arguments; an allowlisted program (e.g. `cat`, if you add it) reads files its own way. Do not add programs that read or write arbitrary files (`cat`, `cp`, `sh`, `python`, `node`, `find -exec`…) unless you accept that.
- The path-argument check is a heuristic.
- `agent_context` sends your instruction files to the agent; redaction is pattern-based and can miss things.
- Agents can read any `.md` in a granted project with `read_file`; profiles only decide what is sent up front.
- `session_memory` stores text written by the agent; redaction is pattern-based. Anyone who can read your data dir sees session summaries and changed file paths.
- Symlink races (TOCTOU) require an attacker who can already write to your projects.
- The login lockout is global (single-user server): someone spamming wrong passwords can lock the approval page for 15 minutes. A restart unlocks it; the WAF and Access rules in [docs/cloudflare.md](cloudflare.md) reduce the risk.
- Anyone with your password and TOTP device can approve connections.
- Used TOTP codes are tracked in memory only: a restart within ~90 s lets a just-used code work again (the password is still required).
- `/authorize` needs no login; constant spam can push your approval page out (limit 1000). Rate-limit `/authorize` and `/token` at Cloudflare if that worries you.
