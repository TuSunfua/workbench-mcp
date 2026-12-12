pub mod context;
pub mod exec;
pub mod fs;
pub mod patch;
pub mod search;
pub mod session;

use std::fmt::Write as _;

use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::config::Mode;
use crate::policy::path::PathError;
use crate::server::AppState;

#[derive(Debug)]
pub enum ToolError {
    Msg(String),
    /// Command ran but failed: show its output as an error result.
    Output(String),
}

impl ToolError {
    pub fn msg(s: impl Into<String>) -> Self {
        ToolError::Msg(s.into())
    }
    pub fn io(e: std::io::Error) -> Self {
        ToolError::Msg(match e.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory".into(),
            std::io::ErrorKind::PermissionDenied => "permission denied".into(),
            _ => e.to_string(),
        })
    }
}

impl From<PathError> for ToolError {
    fn from(e: PathError) -> Self {
        ToolError::Msg(e.to_string())
    }
}

pub type ToolResult = Result<String, ToolError>;

struct Def {
    name: &'static str,
    write: bool,
    destructive: bool,
    desc: &'static str,
    schema: fn() -> Value,
}

const DEFS: &[Def] = &[
    Def {
        name: "server_info",
        write: false,
        destructive: false,
        desc: "Workspace roots, mode, path syntax and allowed commands. Call once first.",
        schema: || json!({"type":"object","properties":{}}),
    },
    Def {
        name: "agent_context",
        write: false,
        destructive: false,
        desc: "The owner's instruction files for your agent (CLAUDE.md, AGENTS.md, GEMINI.md, rules, skills, memory). Call once at the start and follow them. Profile is auto-detected; pass agent to override, path to scope to a subdirectory, file to load a listed item.",
        schema: || json!({"type":"object","properties":{
            "agent":{"type":"string","description":"claude, codex, gemini, cursor, copilot, windsurf, generic, or a configured profile"},
            "path":{"type":"string","description":"workspace dir/file you will work in; default '.'"},
            "file":{"type":"string","description":"load one file from the on-demand list"}}}),
    },
    Def {
        name: "session_memory",
        write: false,
        destructive: false,
        desc: "Your own notes about earlier sessions with this owner (private to your connection). action=recall (default) lists past sessions and open items; get id=N shows one; save stores a short note for this session (title, summary of goal/changes/decisions, open items, key files; no code or secrets); forget id=N or all=true. Recall at the start, save before you finish.",
        schema: || json!({"type":"object","properties":{
            "action":{"type":"string","enum":["recall","get","save","forget"]},
            "id":{"type":"integer","description":"session number; save without id updates this session"},
            "path":{"type":"string","description":"recall: only sessions about this dir; save: the dir this session worked in"},
            "title":{"type":"string","description":"<=120 chars"},
            "summary":{"type":"string","description":"<=2000 chars"},
            "open":{"type":"array","items":{"type":"string"},"description":"open items, replaces the list"},
            "files":{"type":"array","items":{"type":"string"},"description":"key file paths"},
            "all":{"type":"boolean","description":"forget every session"}}}),
    },
    Def {
        name: "list_dir",
        write: false,
        destructive: false,
        desc: "Compact tree of a directory (gitignore-aware). Prefer small depth.",
        schema: || json!({"type":"object","properties":{
            "path":{"type":"string","description":"default '.'"},
            "depth":{"type":"integer","description":"1-8, default 2"},
            "max_entries":{"type":"integer","description":"default 300"},
            "hidden":{"type":"boolean","description":"include dotfiles"}}}),
    },
    Def {
        name: "read_file",
        write: false,
        destructive: false,
        desc: "Read a line range of a text file. Output lines are 'N|text'. Use offset/limit to page; read only what you need.",
        schema: || json!({"type":"object","required":["path"],"properties":{
            "path":{"type":"string"},
            "offset":{"type":"integer","description":"first line, 1-based, default 1"},
            "limit":{"type":"integer","description":"lines; default and max are in server_info"},
            "line_numbers":{"type":"boolean","description":"default true"}}}),
    },
    Def {
        name: "search",
        write: false,
        destructive: false,
        desc: "Search file contents (Rust regex, or literal). Results grouped by file as 'N: line'. Use glob/path to narrow, files_only to just list files.",
        schema: || json!({"type":"object","required":["pattern"],"properties":{
            "pattern":{"type":"string"},
            "path":{"type":"string","description":"dir or file, default '.'"},
            "glob":{"type":"string","description":"e.g. '*.rs' or 'src/**/*.ts'"},
            "literal":{"type":"boolean"},
            "ignore_case":{"type":"boolean"},
            "context":{"type":"integer","description":"lines around each match, max 10"},
            "max_results":{"type":"integer","description":"default 100"},
            "files_only":{"type":"boolean"},
            "hidden":{"type":"boolean"}}}),
    },
    Def {
        name: "find_files",
        write: false,
        destructive: false,
        desc: "Find paths by glob (gitignore-aware), e.g. '**/Cargo.toml'.",
        schema: || json!({"type":"object","required":["glob"],"properties":{
            "glob":{"type":"string"},
            "path":{"type":"string","description":"default '.'"},
            "max_results":{"type":"integer","description":"default 200"},
            "hidden":{"type":"boolean"}}}),
    },
    Def {
        name: "edit_file",
        write: true,
        destructive: false,
        desc: "Apply exact string replacements to a file, atomically. Each old_string must match exactly once unless replace_all. All-or-nothing.",
        schema: || json!({"type":"object","required":["path","edits"],"properties":{
            "path":{"type":"string"},
            "edits":{"type":"array","minItems":1,"items":{"type":"object","required":["old_string","new_string"],"properties":{
                "old_string":{"type":"string"},
                "new_string":{"type":"string"},
                "replace_all":{"type":"boolean"}}}}}}),
    },
    Def {
        name: "apply_patch",
        write: true,
        destructive: true,
        desc: "Apply a unified diff (git diff format, many files) atomically: every hunk must match its context or nothing is written. Best for multi-file changes made and tested in your own sandbox. Optional expect_sha256 {path: sha256 prefix from read_file/hash_files} refuses files changed since you read them. Supports new and deleted files, not renames or binaries.",
        schema: || json!({"type":"object","required":["patch"],"properties":{
            "patch":{"type":"string","description":"unified diff; paths relative to dir (a/ b/ prefixes are stripped)"},
            "dir":{"type":"string","description":"base dir for patch paths, default '.' (first root) or '@name'"},
            "expect_sha256":{"type":"object","additionalProperties":{"type":"string"}},
            "dry_run":{"type":"boolean","description":"check only, write nothing"}}}),
    },
    Def {
        name: "hash_files",
        write: false,
        destructive: false,
        desc: "sha256 (12 hex) and size of files, to check a copy you edit elsewhere matches the owner's before apply_patch.",
        schema: || json!({"type":"object","required":["paths"],"properties":{
            "paths":{"type":"array","items":{"type":"string"},"maxItems":500}}}),
    },
    Def {
        name: "write_file",
        write: true,
        destructive: true,
        desc: "Create a file (parents created). Refuses to replace an existing file unless overwrite=true; prefer edit_file for changes.",
        schema: || json!({"type":"object","required":["path","content"],"properties":{
            "path":{"type":"string"},
            "content":{"type":"string"},
            "overwrite":{"type":"boolean"}}}),
    },
    Def {
        name: "run_command",
        write: false,
        destructive: true,
        desc: "Run an allowlisted program with args (no shell: no pipes, globs or redirects). Long output is head+tail; page the rest with read_output. Prefer terse flags (git status --short, git diff --stat).",
        schema: || json!({"type":"object","required":["program"],"properties":{
            "program":{"type":"string","description":"e.g. 'git'"},
            "args":{"type":"array","items":{"type":"string"}},
            "cwd":{"type":"string","description":"default '.'"},
            "timeout_secs":{"type":"integer"}}}),
    },
    Def {
        name: "read_output",
        write: false,
        destructive: false,
        desc: "Page through the full output of a recent run_command by id.",
        schema: || json!({"type":"object","required":["id"],"properties":{
            "id":{"type":"integer"},
            "stream":{"type":"string","enum":["stdout","stderr"]},
            "offset":{"type":"integer","description":"byte offset"},
            "limit":{"type":"integer","description":"bytes"}}}),
    },
];

fn available(def: &Def, app: &AppState) -> bool {
    match def.name {
        "run_command" | "read_output" => app.policy.summary_programs(app.cfg.server.mode) != "none",
        "agent_context" => app.cfg.context.enabled,
        "session_memory" => app.cfg.memory.enabled,
        _ => !def.write || app.cfg.server.mode == Mode::ReadWrite,
    }
}

pub fn list(app: &AppState) -> Value {
    let tools: Vec<Value> = DEFS
        .iter()
        .filter(|d| available(d, app))
        .map(|d| {
            let read_only = !d.write && !matches!(d.name, "run_command");
            json!({
                "name": d.name,
                "description": d.desc,
                "inputSchema": (d.schema)(),
                "annotations": {
                    "readOnlyHint": read_only,
                    "destructiveHint": d.destructive,
                    "openWorldHint": false,
                }
            })
        })
        .collect();
    json!({ "tools": tools })
}

fn parse<T: DeserializeOwned>(args: Value) -> Result<T, ToolError> {
    serde_json::from_value(args).map_err(|e| ToolError::msg(format!("invalid arguments: {e}")))
}

pub fn server_info(app: &AppState) -> String {
    let mut s = String::from("workbench-mcp ");
    s.push_str(env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        s,
        "\nmode: {}\nroots (relative paths use the first; others via '@name/path'):",
        match app.cfg.server.mode {
            Mode::ReadOnly => "read_only",
            Mode::ReadWrite => "read_write",
        }
    );
    for (i, (n, p)) in app.guard.roots().iter().enumerate() {
        let _ = writeln!(
            s,
            "  {}@{} = {}",
            if i == 0 { "*" } else { " " },
            n,
            p.display()
        );
    }
    s.push_str("commands:\n");
    s.push_str(&app.policy.describe(app.cfg.server.mode));
    s.push_str(&app.cfg.limits.summary());
    s.push_str("secrets (.env, keys, .git internals…) are hidden from file tools.\n");
    s
}

/// Dispatch a tool call. Returns (text, is_error). Filesystem tools run on the
/// blocking pool so a big search never stalls the async runtime.
pub async fn call(
    app: &crate::server::App,
    name: &str,
    args: Value,
    client_id: &str,
    sid: Option<&str>,
) -> (String, bool) {
    let args = if args.is_null() { json!({}) } else { args };
    let Some(def) = DEFS.iter().find(|d| d.name == name) else {
        return (format!("unknown tool '{name}'"), true);
    };
    if !available(def, app) {
        return (
            format!("tool '{name}' is disabled in this server mode"),
            true,
        );
    }
    let touched = touched_paths(name, &args);
    let command = command_label(name, &args);
    let res: ToolResult = match name {
        "server_info" => Ok(server_info(app)),
        "run_command" => match parse(args) {
            Ok(a) => exec::run_command(app, a).await,
            Err(e) => Err(e),
        },
        _ => {
            let app2 = app.clone();
            let name2 = name.to_string();
            let cid = client_id.to_string();
            let sid2 = sid.map(String::from);
            // Backpressure: at most max_concurrent_tools file tools at once.
            match app.tool_sem.acquire().await {
                Ok(_permit) => tokio::task::spawn_blocking(move || {
                    sync_call(&app2, &name2, args, &cid, sid2.as_deref())
                })
                .await
                .unwrap_or_else(|_| Err(ToolError::msg("internal error"))),
                Err(_) => Err(ToolError::msg("server is shutting down")),
            }
        }
    };
    if let Ok(t) = &res {
        if name != "session_memory" {
            let mut files = touched;
            if name == "apply_patch" {
                files = patched_paths(t);
            }
            let app2 = app.clone();
            let cid = client_id.to_string();
            let sid2 = sid.map(String::from);
            let _ = tokio::task::spawn_blocking(move || {
                session::record(&app2, &cid, sid2.as_deref(), &files, command.as_deref())
            })
            .await;
        }
    }
    let (mut text, is_err) = match res {
        Ok(t) => (t, false),
        Err(ToolError::Msg(m)) => (format!("error: {m}"), true),
        Err(ToolError::Output(t)) => (t, true),
    };
    let max = app.cfg.limits.max_output_chars;
    if text.len() > max {
        let cut = crate::util::floor_boundary(&text, max - 80);
        text.truncate(cut);
        text.push_str("\n[output truncated at max_output_chars]");
    }
    (text, is_err)
}

/// Files a successful write tool changes (apply_patch is read from its output).
fn touched_paths(name: &str, args: &Value) -> Vec<String> {
    match name {
        "edit_file" | "write_file" => args
            .get("path")
            .and_then(|p| p.as_str())
            .map(|p| vec![p.to_string()])
            .unwrap_or_default(),
        _ => vec![],
    }
}

/// apply_patch reports "M path +a -b sha256=..." per file; dry runs report nothing applied.
fn patched_paths(out: &str) -> Vec<String> {
    if !out.starts_with("applied") {
        return vec![];
    }
    out.lines()
        .skip(1)
        .filter_map(|l| {
            let (op, rest) = l.split_once(' ')?;
            if !matches!(op, "M" | "A" | "D") {
                return None;
            }
            let path = rest.split(" +").next()?.split(" sha256=").next()?;
            Some(path.trim().to_string())
        })
        .collect()
}

/// "program subcommand" for run_command, keeping only word-like subcommands
/// so arguments (which could hold secrets) are never stored.
fn command_label(name: &str, args: &Value) -> Option<String> {
    if name != "run_command" {
        return None;
    }
    let prog = args.get("program")?.as_str()?;
    let word = |s: &str| {
        !s.is_empty()
            && s.len() <= 30
            && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ':')
    };
    if !word(prog) {
        return None;
    }
    let sub = args
        .get("args")
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .and_then(|a| a.as_str())
        .filter(|s| word(s));
    Some(match sub {
        Some(s) => format!("{prog} {s}"),
        None => prog.to_string(),
    })
}

fn sync_call(
    app: &AppState,
    name: &str,
    args: Value,
    client_id: &str,
    sid: Option<&str>,
) -> ToolResult {
    match name {
        "session_memory" => {
            parse(args).and_then(|a| session::session_memory(app, a, client_id, sid))
        }
        "agent_context" => parse(args).and_then(|a| context::agent_context(app, a, client_id)),
        "apply_patch" => parse(args).and_then(|a| patch::apply_patch(app, a)),
        "hash_files" => parse(args).and_then(|a| patch::hash_files(app, a)),
        "list_dir" => parse(args).and_then(|a| fs::list_dir(app, a)),
        "read_file" => parse(args).and_then(|a| fs::read_file(app, a)),
        "search" => parse(args).and_then(|a| search::search(app, a)),
        "find_files" => parse(args).and_then(|a| fs::find_files(app, a)),
        "edit_file" => parse(args).and_then(|a| fs::edit_file(app, a)),
        "write_file" => parse(args).and_then(|a| fs::write_file(app, a)),
        "read_output" => parse(args).and_then(|a| exec::read_output(app, a)),
        _ => Err(ToolError::msg("unknown tool")),
    }
}
