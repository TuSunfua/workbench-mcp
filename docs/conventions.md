# Conventions

Rules for changing this repository, for people and agents alike.

## Language

- Everything in the repo is English: code, comments, docs, commit messages.
- Tool names, descriptions, schemas, errors and instructions sent to agents are English and as short as they can be: agents pay for them on every turn.

## Comments

- Few comments. Code should explain itself through names and structure.
- One `//!` line per module saying what it is.
- Comment only what the code cannot say: a non-obvious reason, a security constraint, a `// SAFETY:` note on `unsafe`. One line where possible.
- No comments that restate the code, section banners or change history.
- Design notes, rationale and rules go in `docs/`, not in code.

## Code

- Rust 2021, MSRV 1.88. `cargo fmt` and `cargo clippy --all-targets -- -D warnings` must be clean.
- No dead code, no unused dependencies. Prefer the standard library and existing helpers in `util.rs`.
- Every path goes through `PathGuard`; every command through the allowlist. Never add a shell or a way around either.
- Writes are atomic and never replace a file the agent did not ask to replace.
- Every limit has a cap; nothing grows without bound (memory, disk, time, process count).
- Refusals tell the agent what to do next in one line, and never suggest working around a policy.

## Token budget

- `tools/list` stays under the budget asserted in `tests/e2e.rs` (currently 7200 bytes). Adding a tool or field means trimming elsewhere.
- Outputs are compact plain text: no decoration, no repeated paths, head + tail for long output.

## Workspaces and agents

- Every workspace and project is treated the same. No code may assume a first or default one.
- Tools take `&ToolCtx` and use `view.guard`; never the full workspace list.
- Claude is supported best, never assumed: no hardcoded client names, origins or wording outside config defaults and `agent_context` profiles.

## Tests

- New behaviour gets a test: a unit test next to the code, or an e2e test in `tests/e2e.rs` for anything an agent sees.
- Security fixes get a test that fails without the fix.
- `cargo test` passes before every push; CI runs fmt, clippy and tests on Linux and macOS.

## Docs

- `docs/` and `AGENTS.md` are written for AI contributors: dense, exact, no marketing. `README.md` is for the owner: short, how to run it.
- User-facing changes update the matching file in `docs/` and, if needed, `README.md` and `config.example.toml`.
