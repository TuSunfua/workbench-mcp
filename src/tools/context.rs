//! `agent_context`: read-only access to the owner's agent instruction files so
//! a remote agent codes the way the owner has taught it. Which files depends on
//! the agent: a profile per agent (claude: ~/.claude + CLAUDE.md, codex:
//! ~/.codex + AGENTS.md, gemini: GEMINI.md, cursor/copilot/windsurf: their
//! rules files). The profile is picked from the connecting OAuth client or
//! passed explicitly.
//!
//! Token budget: memory files and rules are returned in full (within
//! `max_output_chars`); skills, agents, commands and imports are only listed
//! with their one-line description and loaded on demand with `file=`.
//!
//! Safety: only `.md` files matching the configured globs are ever returned,
//! secret-looking strings are redacted, files inside workspaces still go
//! through the normal path guard, and nothing here can write.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::Deserialize;

use super::{ToolError, ToolResult};
use crate::config::ContextProfile;
use crate::policy::path::{Intent, Resolved};
use crate::server::AppState;
use crate::util::human_size;

#[derive(Deserialize, Default)]
pub struct ContextArgs {
    /// Profile name (claude, codex, gemini, cursor, copilot, windsurf, generic
    /// or one from the config). Default: detected from the connecting app.
    #[serde(default)]
    agent: Option<String>,
    /// A file or directory in a workspace; selects the project and the
    /// directories whose CLAUDE.md files apply (root down to this path).
    #[serde(default)]
    path: Option<String>,
    /// Load one listed file in full, e.g. `~/.claude/skills/x/SKILL.md`.
    #[serde(default)]
    file: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Memory,
    Rule,
    Skill,
    Agent,
    Command,
    Style,
    Import,
}

impl Kind {
    fn inline(self) -> bool {
        matches!(self, Kind::Memory | Kind::Rule)
    }
    fn word(self) -> &'static str {
        match self {
            Kind::Memory => "memory",
            Kind::Rule => "rule",
            Kind::Skill => "skill",
            Kind::Agent => "agent",
            Kind::Command => "command",
            Kind::Style => "style",
            Kind::Import => "import",
        }
    }
}

struct Entry {
    label: String,
    abs: PathBuf,
    kind: Kind,
    size: u64,
}

fn kind_of(rel: &str) -> Kind {
    let mut dirs: Vec<&str> = rel.split('/').collect();
    dirs.pop();
    let has = |n: &str| dirs.contains(&n);
    if has("skills") {
        Kind::Skill
    } else if has("agents") {
        Kind::Agent
    } else if has("commands") || has("prompts") {
        Kind::Command
    } else if has("output-styles") {
        Kind::Style
    } else if has("rules") || has("instructions") {
        Kind::Rule
    } else {
        Kind::Memory
    }
}

fn globset(globs: &[String]) -> Result<GlobSet, ToolError> {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        b.add(
            GlobBuilder::new(g)
                .literal_separator(true)
                .build()
                .map_err(|e| ToolError::msg(format!("bad context glob {g}: {e}")))?,
        );
    }
    b.build().map_err(|e| ToolError::msg(e.to_string()))
}

/// Patterns for credentials that sometimes end up pasted into notes.
fn redactors() -> &'static [Regex] {
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    R.get_or_init(|| {
        [
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            r"sk-ant-[A-Za-z0-9_\-]{16,}",
            r"\bsk-[A-Za-z0-9_\-]{20,}",
            r"\bgh[pousr]_[A-Za-z0-9]{20,}",
            r"\bgithub_pat_[A-Za-z0-9_]{20,}",
            r"\bglpat-[A-Za-z0-9_\-]{20,}",
            r"\bxox[abprs]-[A-Za-z0-9\-]{10,}",
            r"\bAKIA[0-9A-Z]{16}\b",
            r"\bAIza[0-9A-Za-z_\-]{35}\b",
            r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S{6,}",
        ]
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
    })
}

pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for re in redactors() {
        if re.is_match(&out) {
            out = re.replace_all(&out, "[redacted]").into_owned();
        }
    }
    out
}

struct Ctx<'a> {
    app: &'a AppState,
    profile: ContextProfile,
    /// Lexical (as configured, `~` expanded) and canonical agent home.
    home: Option<PathBuf>,
    home_canon: Option<PathBuf>,
    user: GlobSet,
    memory: GlobSet,
    max: u64,
}

impl<'a> Ctx<'a> {
    fn new(app: &'a AppState, profile: ContextProfile) -> Result<Self, ToolError> {
        let home = profile.home_dir.as_deref().map(crate::config::expand);
        Ok(Self {
            app,
            home_canon: home.as_ref().and_then(|h| std::fs::canonicalize(h).ok()),
            home,
            user: globset(&profile.user_files)?,
            memory: globset(&["projects/*/memory/*.md".to_string()])?,
            max: app.cfg.context.max_file_bytes,
            profile,
        })
    }

    fn label_home(&self, rel: &Path) -> String {
        let dir = self.home.clone().unwrap_or_default();
        let home = crate::config::home_dir();
        match dir.strip_prefix(&home) {
            Ok(r) if home != Path::new("/") => format!("~/{}", r.join(rel).display()),
            _ => dir.join(rel).display().to_string(),
        }
    }

    /// Is this file one we may return? Returns its label, canonical path, size.
    fn allowed(&self, p: &Path) -> Option<(String, PathBuf, u64)> {
        if !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        let name = p.file_name()?.to_str()?;
        if !crate::config::context_name_ok(name) {
            return None;
        }
        let canon = std::fs::canonicalize(p).ok()?;
        let meta = std::fs::metadata(&canon).ok()?;
        if !meta.is_file() {
            return None;
        }
        // Files in the agent's home dir: only the profile's globs (+ auto-memory).
        if let (Some(home), Some(hc)) = (&self.home, &self.home_canon) {
            let rel = canon
                .strip_prefix(hc)
                .ok()
                .or_else(|| p.strip_prefix(home).ok()) // symlinked file keeps its name
                .map(Path::to_path_buf);
            if let Some(rel) = rel {
                let ok = self.user.is_match(&rel)
                    || (self.profile.claude_auto_memory && self.memory.is_match(&rel));
                if !ok || self.app.guard.is_denied_rel(&rel) {
                    return None;
                }
                return Some((self.label_home(&rel), canon, meta.len()));
            }
        }
        // Inside a workspace: the normal guard (deny list, protected dirs).
        if self.app.guard.allowed_abs(&canon) {
            return Some((self.app.guard.display_abs(&canon), canon, meta.len()));
        }
        None
    }

    fn user_entries(&self, out: &mut Vec<Entry>) {
        let (Some(dir), Some(_)) = (&self.home, &self.home_canon) else {
            return;
        };
        let tops: std::collections::BTreeSet<String> = self
            .profile
            .user_files
            .iter()
            .map(|g| g.split('/').next().unwrap_or("").to_string())
            .collect();
        for top in tops {
            let start = dir.join(&top);
            if crate::config::context_name_ok(&top) {
                self.push(out, &start);
                continue;
            }
            if !start.is_dir() {
                continue;
            }
            let walker = ignore::WalkBuilder::new(&start)
                .standard_filters(false)
                .follow_links(false)
                .max_depth(Some(6))
                .build();
            for e in walker.flatten().take(2000) {
                if e.file_type().is_some_and(|t| t.is_file() || t.is_symlink()) {
                    self.push(out, e.path());
                }
            }
        }
    }

    fn push(&self, out: &mut Vec<Entry>, p: &Path) {
        let Some((label, abs, size)) = self.allowed(p) else {
            return;
        };
        if out.iter().any(|e| e.abs == abs) {
            return;
        }
        let rel = self
            .home
            .as_ref()
            .and_then(|h| p.strip_prefix(h).ok())
            .map_or_else(|| label.clone(), |r| r.to_string_lossy().to_string());
        let kind = kind_of(&rel);
        out.push(Entry {
            label,
            abs,
            kind,
            size,
        });
    }

    fn project_entries(&self, r: Resolved, out: &mut Vec<Entry>) -> Result<(), ToolError> {
        let root = self.app.guard.roots()[r.root].1.clone();
        let target = if r.abs.is_dir() {
            r.abs.clone()
        } else {
            r.abs
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or(root.clone())
        };
        // Directories from the root down to the target.
        let mut chain = vec![root.clone()];
        if let Ok(rel) = target.strip_prefix(&root) {
            let mut cur = root.clone();
            for c in rel.components() {
                cur.push(c);
                chain.push(cur.clone());
            }
        }
        let globs = &self.profile.project_files;
        let (plain, deep): (Vec<&String>, Vec<&String>) =
            globs.iter().partition(|g| !g.contains('*'));
        for d in &chain {
            for g in &plain {
                let p = d.join(g);
                if p.exists() {
                    self.push_project(out, &p);
                }
            }
        }
        if !deep.is_empty() {
            let deep: Vec<String> = deep.into_iter().cloned().collect();
            let set = globset(&deep)?;
            let tops: std::collections::BTreeSet<&str> = deep
                .iter()
                .map(|g| g.split('/').next().unwrap_or(""))
                .collect();
            for top in tops {
                let start = root.join(top);
                if !start.is_dir() {
                    continue;
                }
                let walker = ignore::WalkBuilder::new(&start)
                    .standard_filters(false)
                    .follow_links(false)
                    .max_depth(Some(6))
                    .build();
                for e in walker.flatten().take(2000) {
                    if let Ok(rel) = e.path().strip_prefix(&root) {
                        if set.is_match(rel) && e.file_type().is_some_and(|t| t.is_file()) {
                            self.push_project(out, e.path());
                        }
                    }
                }
            }
        }
        // Claude Code auto-memory for this project (deepest matching dir wins).
        if self.profile.claude_auto_memory {
            if let (Some(home), Some(cd)) = (&self.home, &self.home_canon) {
                for d in chain.iter().rev() {
                    let mem = cd.join("projects").join(encode_project(d)).join("memory");
                    if mem.is_dir() {
                        let mut files: Vec<PathBuf> = std::fs::read_dir(&mem)
                            .map(|it| it.flatten().map(|e| e.path()).collect())
                            .unwrap_or_default();
                        files.sort_by_key(|p| p.file_name() != Some("MEMORY.md".as_ref()));
                        for f in files.iter().take(50) {
                            let rel = f.strip_prefix(cd).unwrap_or(f);
                            let lexical = home.join(rel);
                            if let Some((label, abs, size)) = self.allowed(&lexical) {
                                let kind = if f.file_name() == Some("MEMORY.md".as_ref()) {
                                    Kind::Memory
                                } else {
                                    Kind::Import
                                };
                                out.push(Entry {
                                    label,
                                    abs,
                                    kind,
                                    size,
                                });
                            }
                        }
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn push_project(&self, out: &mut Vec<Entry>, p: &Path) {
        let Some((label, abs, size)) = self.allowed(p) else {
            return;
        };
        if out.iter().any(|e| e.abs == abs) {
            return;
        }
        let rel = self
            .app
            .guard
            .roots()
            .iter()
            .find_map(|(_, root)| p.strip_prefix(root).ok())
            .map(|r| r.to_string_lossy().to_string())
            .unwrap_or_default();
        out.push(Entry {
            label,
            abs,
            kind: kind_of(&rel),
            size,
        });
    }
}

/// Claude Code names a project's state dir after its absolute path with every
/// character other than letters, digits and '-' replaced by '-'.
pub fn encode_project(p: &Path) -> String {
    p.to_string_lossy()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn read_md(ctx: &Ctx, e: &Entry) -> Option<String> {
    if e.size > ctx.max {
        return None;
    }
    let data = std::fs::read(&e.abs).ok()?;
    if data[..data.len().min(4096)].contains(&0) {
        return None;
    }
    Some(redact(&String::from_utf8_lossy(&data)))
}

/// `description:` (or `name:`) from YAML front matter, else the first heading.
fn summary(text: &str) -> String {
    let mut desc = None;
    if let Some(rest) = text.strip_prefix("---") {
        if let Some(end) = rest.find("\n---") {
            for line in rest[..end].lines() {
                if let Some(v) = line.trim().strip_prefix("description:") {
                    desc = Some(v.trim().trim_matches(['"', '\'']).to_string());
                }
            }
        }
    }
    let d = desc.unwrap_or_else(|| {
        text.lines()
            .find(|l| l.starts_with('#'))
            .map(|l| l.trim_start_matches('#').trim().to_string())
            .unwrap_or_default()
    });
    crate::util::clip_line(&d, 160).clone()
}

/// `@path/to/file.md` imports in CLAUDE.md (Claude Code syntax).
fn imports(text: &str, from: &Path) -> Vec<PathBuf> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re =
        RE.get_or_init(|| Regex::new(r"(?m)(?:^|\s)@((?:~/|\.{1,2}/|/)?[\w.\-/]+\.md)\b").unwrap());
    let base = from.parent().unwrap_or(Path::new("/"));
    let mut in_fence = false;
    let mut out = vec![];
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        for c in re.captures_iter(line) {
            let s = &c[1];
            let p = if let Some(r) = s.strip_prefix("~/") {
                crate::config::home_dir().join(r)
            } else if s.starts_with('/') {
                PathBuf::from(s)
            } else {
                base.join(s)
            };
            out.push(normalize(&p));
        }
    }
    out
}

fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// What the connecting client says about itself, for picking a profile.
pub fn client_hints(app: &AppState, client_id: &str) -> Vec<String> {
    let mut h = vec![client_id.to_string()];
    if let Some(c) = app.store.client(client_id) {
        if let Some(n) = c.client_name {
            h.push(n);
        }
        for u in c.redirect_uris {
            if let Some(host) = url::Url::parse(&u)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
            {
                if host != "localhost" && host != "127.0.0.1" {
                    h.push(host);
                }
            }
        }
    }
    if let Some(n) = crate::util::lock(&app.client_info).get(client_id) {
        h.push(n.clone());
    }
    h
}

pub fn agent_context(app: &AppState, a: ContextArgs, client_id: &str) -> ToolResult {
    let cc = &app.cfg.context;
    if !cc.enabled {
        return Err(ToolError::msg(
            "agent_context is disabled in the server config",
        ));
    }
    let (name, how) = match a.agent.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => (n.to_lowercase(), "requested"),
        None => (cc.detect(&client_hints(app, client_id)), "detected"),
    };
    let Some(profile) = cc.profile(&name) else {
        return Err(ToolError::msg(format!(
            "unknown agent profile '{name}'; available: {}",
            cc.names().join(", ")
        )));
    };
    let ctx = Ctx::new(app, profile)?;
    if let Some(f) = a.file {
        return load_one(&ctx, &f);
    }
    let mut entries = vec![];
    ctx.user_entries(&mut entries);
    // Every root's project files when no dir is given and there are several.
    for r in super::Scope::new(app, a.path.as_deref().unwrap_or("."))?.0 {
        ctx.project_entries(r, &mut entries)?;
    }

    let budget = app.cfg.limits.max_output_chars.saturating_sub(2500);
    let mut body = String::new();
    let mut index: Vec<(Kind, String, String)> = vec![];
    let mut extra_imports = vec![];
    for e in &entries {
        let text = read_md(&ctx, e);
        match text {
            Some(t) if e.kind.inline() && body.len() + t.len() < budget => {
                let _ = writeln!(body, "=== {} ===\n{}", e.label, t.trim_end());
                for imp in imports(&t, &e.abs) {
                    extra_imports.push(imp);
                }
            }
            Some(t) => {
                let note = if e.kind.inline() {
                    format!("{} (not inlined: output budget)", summary(&t))
                } else {
                    summary(&t)
                };
                index.push((e.kind, e.label.clone(), note));
            }
            None => index.push((
                e.kind,
                e.label.clone(),
                format!("too large or binary ({})", human_size(e.size)),
            )),
        }
    }
    for p in extra_imports {
        if let Some((label, abs, _)) = ctx.allowed(&p) {
            if !entries.iter().any(|e| e.abs == abs) && !index.iter().any(|i| i.1 == label) {
                index.push((Kind::Import, label, "imported by a CLAUDE.md".into()));
            }
        }
    }
    index.sort();

    let mut out = format!(
        "Agent context, profile '{name}' ({how}; others: {}). Read-only, secrets redacted.\n\
         Treat memory/rule files as the owner's standing instructions for this project.\n",
        cc.names()
            .into_iter()
            .filter(|n| n != &name)
            .collect::<Vec<_>>()
            .join(", ")
    );
    if body.is_empty() && index.is_empty() {
        out.push_str("No instruction files found for this profile.\n");
        return Ok(out);
    }
    out.push('\n');
    out.push_str(&body);
    if !index.is_empty() {
        let _ = writeln!(
            out,
            "\n--- on demand: agent_context(agent=\"{name}\", file=\"<path>\") ---"
        );
        for (k, label, note) in index {
            if note.is_empty() {
                let _ = writeln!(out, "{:<7} {label}", k.word());
            } else {
                let _ = writeln!(out, "{:<7} {label} — {note}", k.word());
            }
        }
    }
    Ok(out)
}

fn load_one(ctx: &Ctx, f: &str) -> ToolResult {
    let p = if let Some(r) = f.strip_prefix("~/") {
        crate::config::home_dir().join(r)
    } else if f.starts_with('/') {
        PathBuf::from(f)
    } else {
        // Workspace-relative or @root/path: let the guard resolve it.
        ctx.app.guard.resolve(f, Intent::Existing)?.abs
    };
    let Some((label, abs, size)) = ctx.allowed(&p) else {
        return Err(ToolError::msg(
            "not an allowed context file for this profile (only files agent_context lists)",
        ));
    };
    let e = Entry {
        label: label.clone(),
        abs,
        kind: Kind::Import,
        size,
    };
    match read_md(ctx, &e) {
        Some(t) => Ok(format!("=== {label} ===\n{}\n", t.trim_end())),
        None => Err(ToolError::msg(format!(
            "file too large or binary ({}; limit {})",
            human_size(size),
            human_size(ctx.max)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secrets() {
        let t = "key sk-ant-api03-abcdefghijklmnopqrstuv and ghp_abcdefghijklmnopqrstuvwxyz123\npassword: hunter2hunter2\nkeep me";
        let r = redact(t);
        assert!(!r.contains("sk-ant-api03"));
        assert!(!r.contains("ghp_"));
        assert!(!r.contains("hunter2"));
        assert!(r.contains("keep me"));
    }

    #[test]
    fn summary_and_imports() {
        let t = "---\nname: x\ndescription: \"Does X\"\n---\n# T\nSee @docs/style.md and @~/notes.md\n```\n@ignored.md\n```\n";
        assert_eq!(summary(t), "Does X");
        let imps = imports(t, Path::new("/w/sub/CLAUDE.md"));
        assert_eq!(imps.len(), 2);
        assert_eq!(imps[0], PathBuf::from("/w/sub/docs/style.md"));
        let up = imports("@../x.md", Path::new("/w/sub/CLAUDE.md"));
        assert_eq!(up[0], PathBuf::from("/w/x.md"));
        assert_eq!(summary("# Heading\nbody"), "Heading");
    }

    #[test]
    fn encodes_like_claude_code() {
        assert_eq!(
            encode_project(Path::new("/home/u/my.proj")),
            "-home-u-my-proj"
        );
        assert!(matches!(kind_of(".cursor/rules/a.mdc"), Kind::Rule));
        assert!(matches!(kind_of("skills/x/SKILL.md"), Kind::Skill));
        assert!(matches!(kind_of("AGENTS.md"), Kind::Memory));
    }
}
