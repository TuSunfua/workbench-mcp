pub mod context;
pub mod exec;
pub mod fileop;
pub mod fs;
pub mod outline;
pub mod patch;
pub mod search;
pub mod session;

use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use std::path::Path;
use std::sync::Arc;

use crate::policy::path::{Intent, PathError, Resolved};
use crate::server::{App, AppState};
use crate::workspace::Workspace;

/// One MCP request: who calls, the workspaces its approval granted, and the
/// one its session works in (set when only one is granted or once picked).
#[derive(Clone)]
pub struct Caller {
    pub app: App,
    pub client_id: String,
    pub family: String,
    pub sid: Option<String>,
    pub granted: Vec<Arc<Workspace>>,
    pub ws: Option<Arc<Workspace>>,
}

/// One tool call in the session's workspace.
#[derive(Clone)]
pub struct ToolCtx {
    pub app: App,
    pub ws: Arc<Workspace>,
    pub client_id: String,
    /// Token family (one approval); jobs are scoped to it.
    pub family: String,
    pub sid: Option<String>,
}

impl std::ops::Deref for ToolCtx {
    type Target = AppState;
    fn deref(&self) -> &AppState {
        &self.app
    }
}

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
        desc: "This session's workspace: project paths, mode, commands with subcommands, limits.",
        schema: || json!({"type":"object","properties":{}}),
    },
    Def {
        name: "use_workspace",
        write: false,
        destructive: false,
        desc: "Call first: pick this session's workspace by name. Fixed for the session.",
        schema: || json!({"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}),
    },
    Def {
        name: "agent_context",
        write: false,
        destructive: false,
        desc: "The owner's instructions for your agent (CLAUDE.md, AGENTS.md, rules, skills). Read once at the start; follow them.",
        schema: || json!({"type":"object","properties":{
            "agent":{"type":"string","description":"claude, codex, gemini…; auto-detected"},
            "path":{"type":"string","description":"dir you work in"},
            "file":{"type":"string","description":"load one listed file"}}}),
    },
    Def {
        name: "session_memory",
        write: false,
        destructive: false,
        desc: "Your notes on past sessions here. recall (default) at the start; save before you finish (title, summary, open items, files; no code or secrets).",
        schema: || json!({"type":"object","properties":{
            "action":{"type":"string","enum":["recall","get","save","forget"]},
            "id":{"type":"integer"},
            "path":{"type":"string","description":"dir this is about"},
            "title":{"type":"string","maxLength":120},
            "summary":{"type":"string","maxLength":2000},
            "open":{"type":"array","items":{"type":"string"},"description":"open items (replaces)"},
            "files":{"type":"array","items":{"type":"string"}},
            "all":{"type":"boolean","description":"forget all"}}}),
    },
    Def {
        name: "list_dir",
        write: false,
        destructive: false,
        desc: "Directory tree, gitignore-aware.",
        schema: || json!({"type":"object","properties":{
            "path":{"type":"string"},
            "depth":{"type":"integer","description":"1-8, default 2"},
            "max_entries":{"type":"integer","description":"default 300"},
            "hidden":{"type":"boolean"}}}),
    },
    Def {
        name: "outline",
        write: false,
        destructive: false,
        desc: "Symbols with line numbers, for a file or a dir's source files; then read_file only the lines you need.",
        schema: || json!({"type":"object","properties":{
            "path":{"type":"string","description":"file or dir, default '.'"},
            "glob":{"type":"string","description":"e.g. '*.rs'"}}}),
    },
    Def {
        name: "read_file",
        write: false,
        destructive: false,
        desc: "Read lines as 'N|text'; header has the sha256. Page with offset/limit.",
        schema: || json!({"type":"object","required":["path"],"properties":{
            "path":{"type":"string"},
            "offset":{"type":"integer","description":"first line, 1-based"},
            "limit":{"type":"integer"},
            "line_numbers":{"type":"boolean","description":"default true"}}}),
    },
    Def {
        name: "search",
        write: false,
        destructive: false,
        desc: "Regex (or literal) search in file contents, gitignore-aware. Output: file, then 'N: line'.",
        schema: || json!({"type":"object","required":["pattern"],"properties":{
            "pattern":{"type":"string"},
            "path":{"type":"string"},
            "glob":{"type":"string","description":"e.g. '*.rs'"},
            "literal":{"type":"boolean"},
            "ignore_case":{"type":"boolean"},
            "context":{"type":"integer","description":"max 10"},
            "max_results":{"type":"integer","description":"default 100"},
            "files_only":{"type":"boolean"},
            "hidden":{"type":"boolean"}}}),
    },
    Def {
        name: "find_files",
        write: false,
        destructive: false,
        desc: "Find paths by glob, e.g. '**/Cargo.toml'; gitignore-aware.",
        schema: || json!({"type":"object","required":["glob"],"properties":{
            "glob":{"type":"string"},
            "path":{"type":"string"},
            "max_results":{"type":"integer","description":"default 200"},
            "hidden":{"type":"boolean"}}}),
    },
    Def {
        name: "edit_file",
        write: true,
        destructive: false,
        desc: "Replace exact text in a file, atomically. old_string must match once unless replace_all; edits[] for several. expect_sha256 guards against changes since read_file.",
        schema: || json!({"type":"object","required":["path"],"properties":{
            "path":{"type":"string"},
            "old_string":{"type":"string"},
            "new_string":{"type":"string"},
            "replace_all":{"type":"boolean"},
            "edits":{"type":"array","items":{"type":"object","required":["old_string","new_string"],"properties":{
                "old_string":{"type":"string"},
                "new_string":{"type":"string"},
                "replace_all":{"type":"boolean"}}}},
            "expect_sha256":{"type":"string","description":"from read_file"}}}),
    },
    Def {
        name: "apply_patch",
        write: true,
        destructive: true,
        desc: "Apply a unified diff (many files) atomically: every hunk matches or nothing is written. Adds, deletes, renames (git diff -M) OK; no binaries.",
        schema: || json!({"type":"object","required":["patch"],"properties":{
            "patch":{"type":"string"},
            "dir":{"type":"string","description":"base dir"},
            "expect_sha256":{"type":"object","additionalProperties":{"type":"string"},"description":"path: sha256 prefix"},
            "dry_run":{"type":"boolean"}}}),
    },
    Def {
        name: "file_info",
        write: false,
        destructive: false,
        desc: "Per path: sha256 (12 hex), size, mtime, or dir/missing.",
        schema: || json!({"type":"object","required":["paths"],"properties":{
            "paths":{"type":"array","items":{"type":"string"},"maxItems":500}}}),
    },
    Def {
        name: "write_file",
        write: true,
        destructive: true,
        desc: "Create a file (and parents). overwrite=true to replace.",
        schema: || json!({"type":"object","required":["path","content"],"properties":{
            "path":{"type":"string"},
            "content":{"type":"string"},
            "overwrite":{"type":"boolean"}}}),
    },
    Def {
        name: "file_op",
        write: true,
        destructive: true,
        desc: "Move, copy, delete or mkdir. Replaces nothing unless overwrite (files); a non-empty dir delete needs recursive.",
        schema: || json!({"type":"object","required":["action","path"],"properties":{
            "action":{"type":"string","enum":["move","copy","delete","mkdir"]},
            "path":{"type":"string"},
            "to":{"type":"string","description":"target for move/copy"},
            "overwrite":{"type":"boolean"},
            "recursive":{"type":"boolean"}}}),
    },
    Def {
        name: "run_command",
        write: false,
        destructive: true,
        desc: "Run an allowed program, no shell (no pipes, globs, redirects). Returns after wait_secs; longer runs continue, see read_output. Long output shows head+tail.",
        schema: || json!({"type":"object","required":["program"],"properties":{
            "program":{"type":"string"},
            "args":{"type":"array","items":{"type":"string"}},
            "cwd":{"type":"string"},
            "timeout_secs":{"type":"integer"},
            "wait_secs":{"type":"integer"}}}),
    },
    Def {
        name: "read_output",
        write: false,
        destructive: false,
        desc: "Wait for, stop or page a run_command by id. No id: list recent commands.",
        schema: || json!({"type":"object","properties":{
            "id":{"type":"integer"},
            "wait_secs":{"type":"integer"},
            "stop":{"type":"boolean"},
            "stream":{"type":"string","enum":["stdout","stderr"]},
            "offset":{"type":"integer","description":"bytes"},
            "limit":{"type":"integer","description":"bytes"}}}),
    },
];

/// Is the tool usable by this caller: in its workspace, or, before one is
/// picked, in any granted workspace.
fn available(def: &Def, c: &Caller) -> bool {
    let any = |f: fn(&Workspace) -> bool| match &c.ws {
        Some(w) => f(w),
        None => c.granted.iter().any(|w| f(w)),
    };
    match def.name {
        "run_command" | "read_output" => any(Workspace::has_commands),
        "agent_context" => c.app.cfg.context.enabled,
        "session_memory" => c.app.cfg.memory.enabled,
        _ => !def.write || any(Workspace::writable),
    }
}

pub fn list(c: &Caller) -> Value {
    let tools: Vec<Value> = DEFS
        .iter()
        .filter(|d| available(d, c))
        .map(|d| {
            // Only hints that differ from the MCP defaults (readOnly=false,
            // destructive=true, openWorld=true), to keep tools/list small.
            // run_command and session_memory change state without being
            // workspace writes, so they are not read-only.
            let mut ann = json!({"openWorldHint": false});
            if !d.write && !matches!(d.name, "run_command" | "session_memory") {
                ann["readOnlyHint"] = json!(true);
            } else if !d.destructive {
                ann["destructiveHint"] = json!(false);
            }
            json!({
                "name": d.name,
                "description": d.desc,
                "inputSchema": (d.schema)(),
                "annotations": ann,
            })
        })
        .collect();
    json!({ "tools": tools })
}

/// Compile a glob; `*` also crosses `/`, so '*.rs' matches at any depth.
fn glob_matcher(g: &str) -> Result<globset::GlobMatcher, ToolError> {
    globset::GlobBuilder::new(g)
        .literal_separator(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| ToolError::msg(format!("bad glob: {e}")))
}

/// What a listing or search covers: `path`, or every project when `path` is ".".
pub(crate) struct Scope(pub Vec<Resolved>);

impl Scope {
    pub fn new(app: &ToolCtx, path: &str) -> Result<Self, ToolError> {
        let roots = app.ws.guard.roots();
        if roots.len() > 1 && matches!(path.trim(), "" | "." | "./") {
            return Ok(Self(
                roots
                    .iter()
                    .enumerate()
                    .map(|(root, r)| Resolved {
                        abs: r.clone(),
                        root,
                        rel: Default::default(),
                    })
                    .collect(),
            ));
        }
        Ok(Self(vec![app.ws.guard.resolve(path, Intent::Existing)?]))
    }

    /// The path itself, when the scope is one path.
    pub fn single(&self) -> Option<&Path> {
        match self.0.as_slice() {
            [r] => Some(&r.abs),
            _ => None,
        }
    }

    pub fn walker(&self) -> ignore::WalkBuilder {
        let mut w = ignore::WalkBuilder::new(&self.0[0].abs);
        for r in &self.0[1..] {
            w.add(&r.abs);
        }
        w
    }

    /// The scope path that `p` was found under.
    pub fn base(&self, p: &Path) -> &Path {
        self.0
            .iter()
            .map(|r| r.abs.as_path())
            .filter(|b| p.starts_with(b))
            .max_by_key(|b| b.as_os_str().len())
            .unwrap_or(&self.0[0].abs)
    }
}

fn glob_filter(
    g: Option<&str>,
) -> Result<impl Fn(&std::path::Path, &std::path::Path) -> bool, ToolError> {
    let m = g.map(glob_matcher).transpose()?;
    Ok(move |root: &std::path::Path, p: &std::path::Path| {
        m.as_ref().is_none_or(|m| {
            m.is_match(p.strip_prefix(root).unwrap_or(p))
                || p.file_name().is_some_and(|n| m.is_match(n))
        })
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct UseArgs {
    name: String,
}

/// Arguments the schema does not name are refused rather than ignored, so a
/// misspelt `limit` never turns into a full-file read.
fn unknown_arg(def: &Def, args: &Value) -> Option<String> {
    let schema = (def.schema)();
    let props = schema["properties"].as_object()?;
    let Some(obj) = args.as_object() else {
        return Some("arguments must be an object".into());
    };
    let bad = obj.keys().find(|k| !props.contains_key(*k))?;
    let known: Vec<&str> = props.keys().map(String::as_str).collect();
    Some(format!(
        "unknown argument '{bad}'; {} takes: {}",
        def.name,
        if known.is_empty() {
            "nothing".into()
        } else {
            known.join(", ")
        }
    ))
}

fn parse<T: DeserializeOwned>(args: Value) -> Result<T, ToolError> {
    serde_json::from_value(args).map_err(|e| ToolError::msg(format!("invalid arguments: {e}")))
}

const MAX_CHANGE_LINES: usize = 5;
/// Without session memory, project changes this recent are shown at a pick.
const RECENT_CHANGES_SECS: u64 = 14 * 86_400;

/// What `use_workspace` answers: the workspace, the paths rule, and the
/// project changes since this caller's last session here.
fn picked(c: &ToolCtx) -> String {
    let w = &c.ws;
    let mode = crate::admin::mode_str(w.mode);
    let mut s = format!("Using {} ({mode}). {}", w.name, paths_rule(w));
    // A caller with no earlier session here has no old notes to mislead it.
    let (since, head) = if c.cfg.memory.enabled {
        match session::last_seen(c) {
            Some(t) => (
                t,
                "since your last session here (UTC); paths in your notes may be old",
            ),
            None => return s,
        }
    } else {
        let t = crate::util::now_secs().saturating_sub(RECENT_CHANGES_SECS);
        (t, "in the last 14 days (UTC)")
    };
    let lines = w.changes_text(|ch| ch.at >= since, MAX_CHANGE_LINES);
    if !lines.is_empty() {
        s.push_str(&format!("\nProject changes {head}:\n{lines}"));
    }
    s
}

/// The paths rule for a workspace, one line.
pub fn paths_rule(w: &Workspace) -> String {
    if w.projects.is_empty() {
        return "No projects yet: ask the owner to add one.".into();
    }
    format!(
        "Paths are relative to {} (absolute ones work too).",
        w.guard.base().display()
    )
}

/// The workspaces this caller may pick from.
pub fn workspace_list(c: &Caller) -> String {
    let mut s = String::from("Workspaces:\n");
    for w in &c.granted {
        s.push_str(&w.describe(false));
    }
    s
}

/// What a tool says before a workspace is picked.
fn pick_hint(c: &Caller) -> String {
    format!(
        "call use_workspace first; it stays fixed for this session. {}",
        workspace_list(c)
    )
}

fn server_info(c: &Caller) -> String {
    let Some(w) = &c.ws else {
        return pick_hint(c);
    };
    let mut s = w.describe(true);
    s.push_str(&c.app.cfg.limits.summary());
    s.push_str("secrets (.env, keys, .git internals…) are hidden.\n");
    s
}

/// Dispatch a tool call. Returns (text, is_error). Filesystem tools run on the
/// blocking pool so a big search never stalls the async runtime.
pub async fn call(caller: &Caller, name: &str, args: Value) -> (String, bool) {
    let args = if args.is_null() { json!({}) } else { args };
    let Some(def) = DEFS.iter().find(|d| d.name == name) else {
        return (format!("unknown tool '{name}'"), true);
    };
    if !available(def, caller) {
        let why = if def.write {
            "the workspace is read-only"
        } else {
            "it is turned off or nothing is allowed"
        };
        return (
            format!("error: tool '{name}' is not available: {why}"),
            true,
        );
    }
    if let Some(e) = unknown_arg(def, &args) {
        return (format!("error: {e}"), true);
    }
    match name {
        "server_info" => return (server_info(caller), false),
        "use_workspace" => {
            return match parse::<UseArgs>(args) {
                Ok(a) => match crate::mcp::pick_workspace(caller, &a.name) {
                    Ok(w) => {
                        let ctx = ToolCtx {
                            app: caller.app.clone(),
                            ws: w,
                            client_id: caller.client_id.clone(),
                            family: caller.family.clone(),
                            sid: caller.sid.clone(),
                        };
                        (picked(&ctx), false)
                    }
                    Err(e) => (format!("error: {e}"), true),
                },
                Err(ToolError::Msg(m) | ToolError::Output(m)) => (format!("error: {m}"), true),
            }
        }
        _ => {}
    }
    let Some(ws) = caller.ws.clone() else {
        return (format!("error: {}", pick_hint(caller)), true);
    };
    let notice = caller
        .sid
        .as_deref()
        .and_then(|sid| crate::mcp::catch_up(&caller.app, sid, &ws))
        .map(|heard| {
            format!(
                "The owner changed this workspace's projects during your session (UTC); \
                 recheck paths you noted:\n{}{}\n\n",
                ws.changes_text(|c| c.n > heard, MAX_CHANGE_LINES),
                paths_rule(&ws)
            )
        });
    let ctx = &ToolCtx {
        app: caller.app.clone(),
        ws,
        client_id: caller.client_id.clone(),
        family: caller.family.clone(),
        sid: caller.sid.clone(),
    };
    let touched = touched_paths(name, &args);
    let command = command_label(name, &args);
    let res: ToolResult = match name {
        "run_command" => match parse(args) {
            Ok(a) => exec::run_command(ctx, a).await,
            Err(e) => Err(e),
        },
        "read_output" => match parse(args) {
            Ok(a) => exec::read_output(ctx, a).await,
            Err(e) => Err(e),
        },
        _ => {
            let c = ctx.clone();
            let name2 = name.to_string();
            match ctx.tool_sem.acquire().await {
                Ok(_permit) => tokio::task::spawn_blocking(move || sync_call(&c, &name2, args))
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
            let c = ctx.clone();
            let _ = tokio::task::spawn_blocking(move || {
                session::record(&c, &files, command.as_deref())
            })
            .await;
        }
    }
    let (mut text, is_err) = match res {
        Ok(t) => (t, false),
        Err(ToolError::Msg(m)) => (format!("error: {m}"), true),
        Err(ToolError::Output(t)) => (t, true),
    };
    let max = ctx.cfg.limits.max_output_chars;
    if text.len() > max {
        let cut = crate::util::floor_boundary(&text, max - 80);
        text.truncate(cut);
        text.push_str("\n[output truncated at max_output_chars]");
    }
    if let Some(n) = notice {
        text.insert_str(0, &n);
    }
    (text, is_err)
}

/// Files a successful write tool changes (apply_patch is read from its output).
fn touched_paths(name: &str, args: &Value) -> Vec<String> {
    match name {
        "edit_file" | "write_file" | "file_op" => ["path", "to"]
            .iter()
            .filter_map(|k| args.get(*k).and_then(|p| p.as_str()))
            .map(String::from)
            .collect(),
        _ => vec![],
    }
}

/// apply_patch reports "M path +a -b sha256=..." per file ("R old -> new ..."
/// for a rename); dry runs report nothing applied.
fn patched_paths(out: &str) -> Vec<String> {
    if !out.starts_with("applied") {
        return vec![];
    }
    out.lines()
        .skip(1)
        .filter_map(|l| {
            let (op, rest) = l.split_once(' ')?;
            if !matches!(op, "M" | "A" | "D" | "R") {
                return None;
            }
            let rest = rest.rsplit_once(" -> ").map_or(rest, |(_, to)| to);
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

fn sync_call(c: &ToolCtx, name: &str, args: Value) -> ToolResult {
    match name {
        "session_memory" => parse(args).and_then(|a| session::session_memory(c, a)),
        "agent_context" => parse(args).and_then(|a| context::agent_context(c, a, &c.client_id)),
        "apply_patch" => parse(args).and_then(|a| patch::apply_patch(c, a)),
        "file_info" => parse(args).and_then(|a| fs::file_info(c, a)),
        "list_dir" => parse(args).and_then(|a| fs::list_dir(c, a)),
        "read_file" => parse(args).and_then(|a| fs::read_file(c, a)),
        "search" => parse(args).and_then(|a| search::search(c, a)),
        "outline" => parse(args).and_then(|a| outline::outline(c, a)),
        "find_files" => parse(args).and_then(|a| fs::find_files(c, a)),
        "edit_file" => parse(args).and_then(|a| fs::edit_file(c, a)),
        "write_file" => parse(args).and_then(|a| fs::write_file(c, a)),
        "file_op" => parse(args).and_then(|a| fileop::file_op(c, a)),
        _ => Err(ToolError::msg("unknown tool")),
    }
}
