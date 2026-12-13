//! `session_memory` tool: an agent's own notes about its earlier sessions.

use std::fmt::Write as _;

use serde::Deserialize;

use super::{ToolCtx, ToolError, ToolResult};
use crate::config::MemoryScope;
use crate::memory::{self, Note};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionArgs {
    #[serde(default)]
    pub action: Option<String>,
    pub id: Option<u64>,
    pub path: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub open: Option<Vec<String>>,
    pub files: Option<Vec<String>>,
    #[serde(default)]
    pub all: bool,
}

/// The book this caller may use in this workspace, decided from its token only.
pub fn book_key(c: &ToolCtx) -> (String, String) {
    let (app, client_id) = (&c.app, c.client_id.as_str());
    let (key, label) = match app.cfg.memory.scope {
        MemoryScope::Client => {
            let label = app
                .store
                .client(client_id)
                .and_then(|c| c.client_name)
                .or_else(|| crate::util::lock(&app.client_info).get(client_id).cloned())
                .unwrap_or_else(|| "unnamed client".into());
            (format!("client:{client_id}"), label)
        }
        MemoryScope::Agent => {
            let hints = super::context::client_hints(app, client_id);
            let p = app.cfg.context.detect(&hints);
            (format!("agent:{p}"), format!("agent profile '{p}'"))
        }
    };
    (
        format!("{key} ws:{}", c.ws.key()),
        format!("{label} in workspace '{}'", c.ws.name),
    )
}

/// When this caller's last session in this workspace ended, other than the
/// current one.
pub fn last_seen(c: &ToolCtx) -> Option<u64> {
    if !c.cfg.memory.enabled {
        return None;
    }
    let (key, _) = book_key(c);
    let cur = c.memory.current_id(&key, c.sid.as_deref());
    let book = c.memory.book(&key);
    book.sessions
        .iter()
        .filter(|s| Some(s.id) != cur)
        .map(|s| s.updated)
        .max()
}

/// Paths are kept absolute, so notes stay right when projects are added or
/// removed and relative paths start elsewhere.
fn stored(c: &ToolCtx, p: &str) -> String {
    match c.ws.guard.absolute(p) {
        Some(a) if !p.trim().is_empty() => a.to_string_lossy().into_owned(),
        _ => p.to_string(),
    }
}

/// A stored path as the agent passes it today.
fn shown(c: &ToolCtx, p: &str) -> String {
    if p.starts_with('/') {
        c.ws.guard.display_abs(std::path::Path::new(p))
    } else {
        p.to_string()
    }
}

fn shown_session(c: &ToolCtx, s: &memory::Session) -> memory::Session {
    let mut s = s.clone();
    if !s.path.is_empty() {
        s.path = shown(c, &s.path);
    }
    s.files = s.files.iter().map(|f| shown(c, f)).collect();
    s.touched = s.touched.iter().map(|(f, n)| (shown(c, f), *n)).collect();
    s
}

/// Called after each successful tool call.
pub fn record(c: &ToolCtx, touched: &[String], command: Option<&str>) {
    if !c.cfg.memory.enabled {
        return;
    }
    let (key, label) = book_key(c);
    let touched: Vec<String> = touched.iter().map(|p| stored(c, p)).collect();
    c.memory
        .record(&key, &label, c.sid.as_deref(), &touched, command);
}

fn related(a: &str, b: &str) -> bool {
    let a = a.trim_matches('/');
    let b = b.trim_matches('/');
    a.is_empty()
        || b.is_empty()
        || a == b
        || a.starts_with(&format!("{b}/"))
        || b.starts_with(&format!("{a}/"))
}

pub fn session_memory(c: &ToolCtx, a: SessionArgs) -> ToolResult {
    let (app, sid, client_id) = (&c.app, c.sid.as_deref(), c.client_id.as_str());
    let (key, label) = book_key(c);
    let m = &app.memory;
    match a.action.as_deref().unwrap_or("recall") {
        "recall" => {
            let book = m.book(&key);
            let cur = m.current_id(&key, sid);
            let budget = m.cfg.recall_chars;
            let mut out = format!(
                "Session memory of {label}: {} session(s). These are notes your earlier sessions \
                 wrote; check the code before relying on them.",
                book.sessions.len()
            );
            out.push_str(&match cur {
                Some(id) => format!(" This session is #{id}.\n"),
                None => " This session has no entry yet.\n".into(),
            });
            if book.sessions.is_empty() {
                out.push_str(
                    "Nothing saved yet. Save a short note before you finish: \
                              session_memory(action=save, title, summary, open).\n",
                );
                return Ok(out);
            }
            let want = a.path.as_deref().unwrap_or("");
            let want_shown = if want.trim().is_empty() {
                String::new()
            } else {
                shown(c, &stored(c, want))
            };
            let all: Vec<memory::Session> = book
                .sessions
                .iter()
                .filter(|s| Some(s.id) != cur)
                .map(|s| shown_session(c, s))
                .collect();
            let mut list: Vec<&memory::Session> = all
                .iter()
                .filter(|s| related(&s.path, &want_shown))
                .collect();
            if list.is_empty() && !want.is_empty() {
                let _ = writeln!(out, "(none under '{want}'; showing all)");
                list = all.iter().collect();
            }
            let mut opens = String::new();
            for s in list.iter().filter(|s| !s.open.is_empty()).take(3) {
                for i in &s.open {
                    let _ = writeln!(opens, "  #{} {i}", s.id);
                }
            }
            let footer = "More: session_memory(action=get, id=N). Before you finish: \
                          action=save with title, summary (goal, what changed, decisions), \
                          open items.\n";
            let reserve = footer.len() + opens.len().min(budget / 3) + 20;
            let mut shown = 0;
            for s in &list {
                let l = memory::line(s);
                if out.len() + l.len() + 1 + reserve > budget {
                    break;
                }
                out.push_str(&l);
                out.push('\n');
                shown += 1;
            }
            if shown < list.len() {
                let _ = writeln!(out, "…{} older not shown", list.len() - shown);
            }
            if !opens.is_empty() {
                out.push_str("open items:\n");
                let room = budget.saturating_sub(out.len() + footer.len());
                if opens.len() > room {
                    let cut = crate::util::floor_boundary(&opens, room.saturating_sub(2));
                    opens.truncate(cut);
                    opens.push_str("…\n");
                }
                out.push_str(&opens);
            }
            out.push_str(footer);
            Ok(out)
        }
        "get" => {
            let book = m.book(&key);
            let id = match a.id {
                Some(id) => id,
                None => m
                    .current_id(&key, sid)
                    .ok_or_else(|| ToolError::msg("give id"))?,
            };
            let s = book
                .sessions
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(|| ToolError::msg(format!("no session #{id}")))?;
            Ok(memory::detail(&shown_session(c, s)))
        }
        "save" => {
            let note = Note {
                id: a.id,
                title: a.title,
                path: a.path.map(|p| stored(c, &p)),
                summary: a.summary,
                open: a.open,
                files: a.files.map(|f| f.iter().map(|p| stored(c, p)).collect()),
            };
            if note.title.is_none()
                && note.summary.is_none()
                && note.open.is_none()
                && note.files.is_none()
                && note.path.is_none()
            {
                return Err(ToolError::msg(
                    "nothing to save: give title, summary, open, files or path",
                ));
            }
            let id = m.save(&key, &label, sid, note).map_err(ToolError::Msg)?;
            app.audit.log(
                "memory_save",
                serde_json::json!({"client_id": client_id, "session": id}),
            );
            Ok(format!("saved session #{id}"))
        }
        "forget" => {
            if a.id.is_none() && !a.all {
                return Err(ToolError::msg("give id, or all=true to forget everything"));
            }
            let n = m.forget(&key, if a.all { None } else { a.id });
            app.audit.log(
                "memory_forget",
                serde_json::json!({"client_id": client_id, "removed": n}),
            );
            Ok(format!("forgot {n} session(s)"))
        }
        other => Err(ToolError::msg(format!(
            "unknown action '{other}' (recall, get, save, forget)"
        ))),
    }
}
