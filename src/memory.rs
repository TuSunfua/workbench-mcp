//! Per-connector session memory. See docs/architecture.md.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::config::MemoryConfig;
use crate::util::now_secs;

pub const MAX_TITLE: usize = 120;
pub const MAX_SUMMARY: usize = 2000;
pub const MAX_ITEMS: usize = 20;
pub const MAX_ITEM: usize = 240;
pub const MAX_FILES: usize = 40;
pub const MAX_PATH: usize = 400;
const MAX_TOUCHED: usize = 60;
const MAX_CMDS: usize = 20;
/// Without an MCP session id, activity this close to the last activity joins
/// the same session.
const IDLE_GAP_SECS: u64 = 30 * 60;
/// Reads refresh a session's `updated` time at most this often.
const READ_TOUCH_SECS: u64 = 60;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Session {
    pub id: u64,
    /// Hash of the MCP session id that produced it, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<String>,
    pub created: u64,
    pub updated: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub open: Vec<String>,
    /// Key files the agent named.
    #[serde(default)]
    pub files: Vec<String>,
    /// Files changed through write tools, with counts (recorded by the server).
    #[serde(default)]
    pub touched: BTreeMap<String, u32>,
    /// Commands run, as "program subcommand", with counts.
    #[serde(default)]
    pub commands: BTreeMap<String, u32>,
    #[serde(default)]
    pub tool_calls: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Book {
    pub key: String,
    pub label: String,
    pub next_id: u64,
    pub sessions: Vec<Session>,
}

/// What an agent sends with `save`.
#[derive(Debug, Default, Clone)]
pub struct Note {
    pub id: Option<u64>,
    pub title: Option<String>,
    pub path: Option<String>,
    pub summary: Option<String>,
    pub open: Option<Vec<String>>,
    pub files: Option<Vec<String>>,
}

pub struct MemoryStore {
    dir: Option<PathBuf>,
    mem: Mutex<HashMap<String, Book>>,
    pub cfg: MemoryConfig,
}

/// File stem for a book key: not reversible to a client id, stable.
pub fn book_id(key: &str) -> String {
    use sha2::Digest;
    crate::util::short_id(&sha2::Sha256::digest(key.as_bytes()))
}

/// A book key with connector and workspace ids from before 8-character ids
/// upgraded.
fn upgrade_key(key: &str) -> String {
    key.split(' ')
        .map(|part| {
            if let Some(f) = part.strip_prefix("connector:") {
                format!("connector:{}", crate::util::upgrade_id(f))
            } else if let Some(w) = part.strip_prefix("ws:") {
                format!("ws:{}", crate::util::upgrade_grant(w))
            } else {
                part.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Move books saved under an older key or file name to where they are
/// looked up now. A book already at the new place is kept.
fn upgrade_books(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut moved = 0;
    for e in rd.flatten().take(100_000) {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Some(mut book) = std::fs::read_to_string(&p)
            .ok()
            .and_then(|t| serde_json::from_str::<Book>(&t).ok())
        else {
            continue;
        };
        book.key = upgrade_key(&book.key);
        let to = dir.join(format!("{}.json", book_id(&book.key)));
        if to == p || to.exists() {
            continue;
        }
        let Ok(data) = serde_json::to_vec(&book) else {
            continue;
        };
        if crate::util::write_private_atomic(&to, &data).is_ok() {
            let _ = std::fs::remove_file(&p);
            moved += 1;
        }
    }
    if moved > 0 {
        tracing::info!("moved {moved} session memory books to 8-character ids");
    }
}

pub fn hash_sid(sid: &str) -> String {
    book_id(&format!("mcp-session:{sid}"))
}

/// Strip control characters (keep newlines when `multiline`), redact secrets,
/// clip to `max` chars.
pub fn clean(s: &str, max: usize, multiline: bool) -> String {
    let s: String = s
        .chars()
        .map(|c| match c {
            '\n' if multiline => '\n',
            '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let s = crate::tools::context::redact(s.trim());
    if s.chars().count() <= max {
        s
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn clean_list(v: &[String], n: usize, max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in v {
        let c = clean(s, max, false);
        if !c.is_empty() && !out.contains(&c) {
            out.push(c);
        }
        if out.len() >= n {
            break;
        }
    }
    out
}

/// Common parent directory of a set of slash paths ("" if none).
fn common_dir(paths: &[&str]) -> String {
    let mut it = paths.iter();
    let Some(first) = it.next() else {
        return String::new();
    };
    let mut parts: Vec<&str> = first.split('/').collect();
    parts.pop(); // file name
    for p in it {
        let q: Vec<&str> = p.split('/').collect();
        let n = parts
            .iter()
            .zip(q.iter().take(q.len().saturating_sub(1)))
            .take_while(|(a, b)| a == b)
            .count();
        parts.truncate(n);
    }
    parts.join("/")
}

/// "2026-12-12 08:05" (UTC).
pub fn fmt_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}

impl MemoryStore {
    pub fn new(data_dir: Option<&Path>, cfg: MemoryConfig) -> anyhow::Result<Self> {
        let dir = match data_dir {
            Some(d) => {
                let dir = d.join("memory");
                if !dir.exists() {
                    std::fs::create_dir_all(&dir)?;
                }
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                Some(dir)
            }
            None => None,
        };
        if let Some(d) = &dir {
            upgrade_books(d);
        }
        Ok(Self {
            dir,
            mem: Mutex::new(HashMap::new()),
            cfg,
        })
    }

    fn path(&self, key: &str) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .map(|d| d.join(format!("{}.json", book_id(key))))
    }

    fn load(&self, mem: &HashMap<String, Book>, key: &str) -> Book {
        let fresh = || Book {
            key: key.to_string(),
            next_id: 1,
            ..Default::default()
        };
        match self.path(key) {
            None => mem.get(key).cloned().unwrap_or_else(fresh),
            Some(p) => {
                let b = std::fs::read_to_string(&p)
                    .ok()
                    .and_then(|t| serde_json::from_str::<Book>(&t).ok());
                match b {
                    Some(b) if b.key == key => b,
                    _ => fresh(),
                }
            }
        }
    }

    fn store(&self, mem: &mut HashMap<String, Book>, book: Book) {
        match self.path(&book.key) {
            None => {
                mem.insert(book.key.clone(), book);
            }
            Some(p) => {
                if book.sessions.is_empty() {
                    let _ = std::fs::remove_file(&p);
                    return;
                }
                match serde_json::to_vec(&book) {
                    Ok(data) => {
                        if let Err(e) = crate::util::write_private_atomic(&p, &data) {
                            tracing::warn!("saving session memory failed: {e}");
                        }
                    }
                    Err(e) => tracing::warn!("encoding session memory failed: {e}"),
                }
            }
        }
    }

    fn prune(&self, book: &mut Book, now: u64) {
        if self.cfg.max_age_days > 0 {
            let cutoff = now.saturating_sub(self.cfg.max_age_days * 86_400);
            book.sessions.retain(|s| s.updated >= cutoff);
        }
        book.sessions.sort_by_key(|s| (s.updated, s.id));
        let n = book.sessions.len();
        if n > self.cfg.max_sessions {
            book.sessions.drain(..n - self.cfg.max_sessions);
        }
    }

    /// Index of the session this MCP session (or, without one, recent
    /// activity) belongs to.
    fn current(book: &Book, sid: Option<&str>, now: u64) -> Option<usize> {
        match sid {
            Some(sid) => {
                let h = hash_sid(sid);
                book.sessions
                    .iter()
                    .rposition(|s| s.mcp.as_deref() == Some(h.as_str()))
            }
            None => book
                .sessions
                .iter()
                .rposition(|s| s.mcp.is_none() && now.saturating_sub(s.updated) < IDLE_GAP_SECS),
        }
    }

    fn create(book: &mut Book, sid: Option<&str>, now: u64) -> usize {
        let id = book.next_id.max(1);
        book.next_id = id + 1;
        book.sessions.push(Session {
            id,
            mcp: sid.map(hash_sid),
            created: now,
            updated: now,
            ..Default::default()
        });
        book.sessions.len() - 1
    }

    /// Id of the session this connection is in, if it has one yet.
    pub fn current_id(&self, key: &str, sid: Option<&str>) -> Option<u64> {
        let mem = crate::util::lock(&self.mem);
        let book = self.load(&mem, key);
        Self::current(&book, sid, now_secs()).map(|i| book.sessions[i].id)
    }

    /// Record what a tool did. Read-only calls only count towards an existing
    /// session; writes and commands start one.
    pub fn record(
        &self,
        key: &str,
        label: &str,
        sid: Option<&str>,
        touched: &[String],
        command: Option<&str>,
    ) {
        let starts = !touched.is_empty() || command.is_some();
        let mut mem = crate::util::lock(&self.mem);
        let mut book = self.load(&mem, key);
        let now = now_secs();
        let idx = match Self::current(&book, sid, now) {
            Some(i) => i,
            None if starts => Self::create(&mut book, sid, now),
            None => return,
        };
        // A read only keeps the session alive; writing the book (an fsync)
        // for every read would churn the disk, so reads are recorded at most
        // once a minute and the call count is a lower bound.
        if !starts && now.saturating_sub(book.sessions[idx].updated) < READ_TOUCH_SECS {
            return;
        }
        let s = &mut book.sessions[idx];
        s.updated = now;
        s.tool_calls = s.tool_calls.saturating_add(1);
        for f in touched {
            let f = clean(f, MAX_PATH, false);
            if f.is_empty() {
                continue;
            }
            if s.touched.contains_key(&f) || s.touched.len() < MAX_TOUCHED {
                *s.touched.entry(f).or_insert(0) += 1;
            }
        }
        if let Some(c) = command {
            let c = clean(c, 60, false);
            if s.commands.contains_key(&c) || s.commands.len() < MAX_CMDS {
                *s.commands.entry(c).or_insert(0) += 1;
            }
        }
        if s.path.is_empty() && !s.touched.is_empty() {
            let keys: Vec<&str> = s.touched.keys().map(String::as_str).collect();
            s.path = common_dir(&keys);
        }
        if !label.is_empty() {
            book.label = clean(label, 80, false);
        }
        self.prune(&mut book, now);
        self.store(&mut mem, book);
    }

    /// Create or update a session note. Returns the session id.
    pub fn save(
        &self,
        key: &str,
        label: &str,
        sid: Option<&str>,
        note: Note,
    ) -> Result<u64, String> {
        let mut mem = crate::util::lock(&self.mem);
        let mut book = self.load(&mem, key);
        let now = now_secs();
        let idx = match note.id {
            Some(id) => book
                .sessions
                .iter()
                .position(|s| s.id == id)
                .ok_or_else(|| format!("no session #{id} in your memory"))?,
            None => match Self::current(&book, sid, now) {
                Some(i) => i,
                None => Self::create(&mut book, sid, now),
            },
        };
        let s = &mut book.sessions[idx];
        if let Some(t) = note.title {
            s.title = clean(&t, MAX_TITLE, false);
        }
        if let Some(p) = note.path {
            s.path = clean(&p, MAX_PATH, false);
        }
        if let Some(t) = note.summary {
            s.summary = clean(&t, MAX_SUMMARY, true);
        }
        if let Some(o) = note.open {
            s.open = clean_list(&o, MAX_ITEMS, MAX_ITEM);
        }
        if let Some(f) = note.files {
            s.files = clean_list(&f, MAX_FILES, MAX_PATH);
        }
        s.updated = now;
        let id = s.id;
        if !label.is_empty() {
            book.label = clean(label, 80, false);
        }
        self.prune(&mut book, now);
        self.store(&mut mem, book);
        Ok(id)
    }

    pub fn book(&self, key: &str) -> Book {
        let mem = crate::util::lock(&self.mem);
        let mut b = self.load(&mem, key);
        b.sessions
            .sort_by_key(|s| std::cmp::Reverse((s.updated, s.id)));
        b
    }

    /// Forget one session, or all (`id = None`). Returns how many were removed.
    pub fn forget(&self, key: &str, id: Option<u64>) -> usize {
        let mut mem = crate::util::lock(&self.mem);
        let mut book = self.load(&mem, key);
        let before = book.sessions.len();
        match id {
            Some(id) => book.sessions.retain(|s| s.id != id),
            None => book.sessions.clear(),
        }
        let n = before - book.sessions.len();
        if n > 0 {
            self.store(&mut mem, book);
        }
        n
    }

    /// For the owner's CLI: every stored book, newest activity first.
    pub fn list_books(dir: &Path) -> Vec<(String, Book)> {
        let mut out = vec![];
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if let Some(b) = std::fs::read_to_string(&p)
                .ok()
                .and_then(|t| serde_json::from_str::<Book>(&t).ok())
            {
                out.push((stem, b));
            }
        }
        out.sort_by_key(|(_, b)| {
            std::cmp::Reverse(b.sessions.iter().map(|s| s.updated).max().unwrap_or(0))
        });
        out
    }
}

/// One line per session for recall lists.
pub fn line(s: &Session) -> String {
    let mut l = format!("#{} {}", s.id, &fmt_time(s.updated)[..10]);
    if !s.path.is_empty() {
        let _ = write!(l, " [{}]", s.path);
    }
    l.push(' ');
    l.push_str(if s.title.is_empty() {
        "(untitled)"
    } else {
        &s.title
    });
    let mut extra = vec![];
    if !s.open.is_empty() {
        extra.push(format!("{} open", s.open.len()));
    }
    if !s.touched.is_empty() {
        extra.push(format!("{} files changed", s.touched.len()));
    }
    if !extra.is_empty() {
        let _ = write!(l, " ({})", extra.join(", "));
    }
    l
}

/// Full view of one session.
pub fn detail(s: &Session) -> String {
    let mut o = format!(
        "#{} {}\n{} → {} UTC, {} tool calls",
        s.id,
        if s.title.is_empty() {
            "(untitled)"
        } else {
            &s.title
        },
        fmt_time(s.created),
        &fmt_time(s.updated)[11..],
        s.tool_calls
    );
    if !s.path.is_empty() {
        let _ = write!(o, ", path {}", s.path);
    }
    o.push('\n');
    if !s.summary.is_empty() {
        let _ = writeln!(o, "summary:\n{}", s.summary);
    }
    if !s.open.is_empty() {
        o.push_str("open:\n");
        for i in &s.open {
            let _ = writeln!(o, "- {i}");
        }
    }
    if !s.files.is_empty() {
        let _ = writeln!(o, "key files: {}", s.files.join(", "));
    }
    if !s.touched.is_empty() {
        let t: Vec<String> = s
            .touched
            .iter()
            .map(|(f, n)| {
                if *n > 1 {
                    format!("{f} ×{n}")
                } else {
                    f.clone()
                }
            })
            .collect();
        let _ = writeln!(o, "changed via tools: {}", t.join(", "));
    }
    if !s.commands.is_empty() {
        let t: Vec<String> = s
            .commands
            .iter()
            .map(|(c, n)| format!("{c} ×{n}"))
            .collect();
        let _ = writeln!(o, "commands: {}", t.join(", "));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(max: usize) -> MemoryStore {
        MemoryStore::new(
            None,
            MemoryConfig {
                max_sessions: max,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn old_books_move_to_new_ids() {
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("memory");
        std::fs::create_dir_all(&mem).unwrap();
        let old = Book {
            key: "connector:Old-Fam_1234567 ws:api@Ab-9_xYz".into(),
            label: "x".into(),
            next_id: 2,
            sessions: vec![Session {
                id: 1,
                title: "kept".into(),
                ..Default::default()
            }],
        };
        let old_file = mem.join("0123456789abcdef.json");
        std::fs::write(&old_file, serde_json::to_vec(&old).unwrap()).unwrap();
        let m = MemoryStore::new(Some(dir.path()), MemoryConfig::default()).unwrap();
        let key = format!(
            "connector:{} ws:api@{}",
            crate::util::upgrade_id("Old-Fam_1234567"),
            crate::util::upgrade_id("Ab-9_xYz")
        );
        assert!(!old_file.exists());
        assert_eq!(m.book(&key).sessions[0].title, "kept");
    }

    #[test]
    fn dates() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00");
        assert_eq!(fmt_time(1_765_526_700), "2025-12-12 08:05");
    }

    #[test]
    fn clean_redacts_and_clips() {
        let c = clean(
            "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789\u{7}x",
            200,
            false,
        );
        assert!(!c.contains("ghp_abc"), "{c}");
        assert!(!c.contains('\u{7}'));
        assert_eq!(clean(&"a".repeat(50), 10, false).chars().count(), 10);
    }

    #[test]
    fn sessions_follow_mcp_ids_and_prune() {
        let m = store(2);
        m.record("k", "Claude", Some("s1"), &["src/a.rs".into()], None);
        m.record(
            "k",
            "Claude",
            Some("s1"),
            &["src/b.rs".into()],
            Some("cargo test"),
        );
        m.record("k", "Claude", Some("s2"), &[], None);
        let b = m.book("k");
        assert_eq!(b.sessions.len(), 1);
        let s = &b.sessions[0];
        assert_eq!(s.touched.len(), 2);
        assert_eq!(s.path, "src");
        assert_eq!(s.commands["cargo test"], 1);
        let id = m
            .save(
                "k",
                "Claude",
                Some("s2"),
                Note {
                    title: Some("second".into()),
                    open: Some(vec!["x".into(), "x".into(), "".into()]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(id, 2);
        assert_eq!(m.book("k").sessions[0].id, 2, "newest first");
        assert_eq!(m.book("k").sessions[0].open, vec!["x".to_string()]);
        m.save("k", "", Some("s3"), Note::default()).unwrap();
        let b = m.book("k");
        assert_eq!(b.sessions.len(), 2, "pruned to max_sessions");
        assert!(b.sessions.iter().all(|s| s.id != 1));
        assert!(m.book("other").sessions.is_empty());
        assert!(m
            .save(
                "other",
                "",
                None,
                Note {
                    id: Some(2),
                    ..Default::default()
                }
            )
            .is_err());
        assert_eq!(m.forget("k", None), 2);
    }

    #[test]
    fn common_dir_works() {
        assert_eq!(common_dir(&["@w/src/a.rs", "@w/src/x/b.rs"]), "@w/src");
        assert_eq!(common_dir(&["a.rs"]), "");
    }
}
