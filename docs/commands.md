# Command allowlist

`run_command` runs only programs allowed in the session's workspace, in a project folder (`cwd`: a path like any other; with one project it defaults to the project, with several it is required, e.g. `api`). Anything else the agent needs from the shell, it asks the owner to run, as one command with one line on why.

## Layers

The rules in effect for a workspace are built in this order:

1. **Standard set**: `STANDARD_COMMANDS_TOML` in `src/config.rs` (git, below). Built in, not in the config file.
2. **Shared rules**: top-level `[[command]]` in the config.
3. **Workspace rules**: `[[workspace.command]]` under that workspace.

A layer that has any rule for a program replaces every rule for that program from the layers below. Then `exclude_commands = ["git", …]` removes programs. `workbench-mcp check` and the agent's `server_info` print the result per workspace. `workbench-mcp command add|remove` edits these layers without opening the file; a running server applies it.

```toml
[[command]]                 # shared: every workspace gets npm test/run
program = "npm"
subcommands = ["test", "run"]

[[workspace]]
name = "client"
mode = "read_only"
projects = ["~/work/app"]
exclude_commands = ["npm"]  # but not this one

[[workspace.command]]       # and git here is read-only status/diff only
program = "git"
read_only = true
subcommands = ["status", "diff"]
```

## Rule fields

| Field | Meaning |
|---|---|
| `program` | bare program name; resolved on `PATH` once at startup |
| `path` | absolute path to use instead of the `PATH` lookup |
| `subcommands` | if set, the first argument must be one of these |
| `deny_args` | refused anywhere in argv; matches `--opt=value`, unambiguous abbreviations, attached values and short bundles (`-qan`) |
| `value_flags` | short options that take a value, so `-mnew` parses as `-m new` and not as a bundle |
| `read_only` | allowed in `read_only` workspaces; leave false for anything that writes |
| `timeout_secs` | default timeout for this program (agents may pass `timeout_secs` up to `max_command_timeout_secs`) |
| `env` | extra environment variables |
| `pass_env` | server environment variables passed through (e.g. `RUSTUP_HOME`) |

Several rules for one program are OR-ed: an invocation is allowed if any rule allows it.

## Checks on every invocation

- No shell: argv is passed to the program directly. Pipes, redirects and `$()` are just text.
- Path-looking arguments (absolute, `~`, containing `..`) must resolve inside a project of the same workspace as `cwd`, and must not name a denied file.
- In a `read_only` workspace only rules with `read_only = true` apply.
- Clean environment: `PATH`, `HOME`, `LANG`, a few no-color/no-pager variables, plus `env` and `pass_env`.

## Standard set (git)

| Rule | Subcommands | Notes |
|---|---|---|
| read (`read_only = true`) | status diff log show blame ls-files ls-tree rev-parse rev-list merge-base describe shortlog show-ref for-each-ref cat-file grep | denies `--output`, `--ext-diff`, `--textconv`, `--filters`, `--no-index`, `--git-dir`, `--work-tree`, `grep -O`… |
| write | add restore switch checkout stash branch mv rm reset tag merge cherry-pick revert | denies `--no-verify` and the same escape options |
| commit | commit | denies `--no-verify` and `-n`; `value_flags` `-m -F -C -c -t` |

Not included on purpose: `push`, `fetch`, `pull`, `rebase`, `config`, `clone` (network, history rewriting or config changes stay with the owner). Git's global options (`-c`, `-C`, `--git-dir`) only work before the subcommand, which must come first, so they cannot slip in.

## Adding a program safely

- Build tools (`cargo`, `npm`, `make`, `pytest`, `go test`) run project code as the server's user. Enable them only for workspaces whose code you trust, or run the server as a dedicated user or in Docker. See [security.md](security.md#threat-model).
- Never allow programs that read or write arbitrary files or run code from arguments: `sh`, `bash`, `cat`, `cp`, `python`, `node`, `find`, `xargs`, `env`.
- Restrict with `subcommands` and `deny_args`; mark only pure reads `read_only = true`.
