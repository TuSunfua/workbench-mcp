pub mod exec;
pub mod fs;
pub mod search;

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
            "limit":{"type":"integer","description":"lines, default 400"},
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
    s.push_str(&format!(
        "\nmode: {}\nroots (relative paths use the first; others via '@name/path'):\n",
        match app.cfg.server.mode {
            Mode::ReadOnly => "read_only",
            Mode::ReadWrite => "read_write",
        }
    ));
    for (i, (n, p)) in app.guard.roots().iter().enumerate() {
        s.push_str(&format!(
            "  {}@{} = {}\n",
            if i == 0 { "*" } else { " " },
            n,
            p.display()
        ));
    }
    s.push_str("commands:\n");
    s.push_str(&app.policy.describe(app.cfg.server.mode));
    s.push_str("secrets (.env, keys, .git internals…) are hidden from file tools.\n");
    s
}

/// Dispatch a tool call. Returns (text, is_error). Filesystem tools run on the
/// blocking pool so a big search never stalls the async runtime.
pub async fn call(app: &crate::server::App, name: &str, args: Value) -> (String, bool) {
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
    let res: ToolResult = match name {
        "server_info" => Ok(server_info(app)),
        "run_command" => match parse(args) {
            Ok(a) => exec::run_command(app, a).await,
            Err(e) => Err(e),
        },
        _ => {
            let app2 = app.clone();
            let name2 = name.to_string();
            tokio::task::spawn_blocking(move || sync_call(&app2, &name2, args))
                .await
                .unwrap_or_else(|_| Err(ToolError::msg("internal error")))
        }
    };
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

fn sync_call(app: &AppState, name: &str, args: Value) -> ToolResult {
    match name {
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
