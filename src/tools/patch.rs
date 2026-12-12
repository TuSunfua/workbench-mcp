//! `apply_patch`: apply a multi-file unified diff atomically, and `hash_files`.
//!
//! Why a diff: an agent that edits in its own sandbox (where it can build and
//! test) only needs to send what changed. A diff is a fraction of the tokens
//! of whole-file writes, and its context lines double as a conflict check:
//! if the owner changed those lines meanwhile, the hunk no longer matches and
//! nothing is written. `expect_sha256` adds an exact check per file.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::fs::write_atomic;
use super::{ToolError, ToolResult};
use crate::policy::path::Intent;
use crate::server::AppState;
use crate::util::human_size;

pub fn sha12(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// Does `data` match an `expect_sha256` prefix (at least 8 hex digits)?
pub fn sha_matches(data: &[u8], expect: &str) -> bool {
    let e = expect.trim().to_lowercase();
    e.len() >= 8 && sha_hex(data).starts_with(&e)
}

fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------- parsing

#[derive(Debug, Default)]
pub struct Hunk {
    old_start: usize,
    /// (' ' | '-' | '+', text without newline)
    lines: Vec<(char, String)>,
    old_no_eol: bool,
    new_no_eol: bool,
}

#[derive(Debug, Default)]
pub struct FilePatch {
    pub old: Option<String>,
    pub new: Option<String>,
    pub hunks: Vec<Hunk>,
}

fn unquote(p: &str) -> Result<String, String> {
    let p = p.trim();
    if let Some(inner) = p.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        let mut out = String::new();
        let mut it = inner.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                match it.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    _ => return Err(format!("unsupported escape in path {p}")),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else {
        Ok(p.to_string())
    }
}

/// `--- a/x\t2024-01-01` -> Some("a/x"); `/dev/null` -> None.
fn header_path(rest: &str) -> Result<Option<String>, String> {
    let rest = rest.split('\t').next().unwrap_or("");
    let p = unquote(rest)?;
    if p == "/dev/null" {
        Ok(None)
    } else {
        Ok(Some(p))
    }
}

fn parse_range(s: &str) -> Result<(usize, usize), String> {
    let (a, b) = match s.split_once(',') {
        Some((a, b)) => (a, b),
        None => (s, "1"),
    };
    Ok((
        a.parse().map_err(|_| format!("bad hunk range {s}"))?,
        b.parse().map_err(|_| format!("bad hunk range {s}"))?,
    ))
}

pub fn parse(patch: &str) -> Result<Vec<FilePatch>, String> {
    let lines: Vec<&str> = patch.split('\n').collect();
    let mut files: Vec<FilePatch> = vec![];
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        if l.starts_with("rename from ") || l.starts_with("copy from ") {
            return Err("renames/copies are not supported; send delete + add instead".into());
        }
        if l.starts_with("Binary files ") || l.starts_with("GIT binary patch") {
            return Err("binary diffs are not supported".into());
        }
        if let Some(rest) = l.strip_prefix("--- ") {
            let next = lines.get(i + 1).copied().unwrap_or("");
            let Some(new_rest) = next.strip_prefix("+++ ") else {
                return Err(format!("line {}: '---' not followed by '+++'", i + 1));
            };
            files.push(FilePatch {
                old: header_path(rest)?,
                new: header_path(new_rest)?,
                hunks: vec![],
            });
            i += 2;
            continue;
        }
        if let Some(rest) = l.strip_prefix("@@ ") {
            let f = files
                .last_mut()
                .ok_or_else(|| format!("line {}: hunk before any file header", i + 1))?;
            let ranges = rest.split(" @@").next().unwrap_or("");
            let mut parts = ranges.split_whitespace();
            let old = parts
                .next()
                .and_then(|x| x.strip_prefix('-'))
                .ok_or("bad hunk header")?;
            let new = parts
                .next()
                .and_then(|x| x.strip_prefix('+'))
                .ok_or("bad hunk header")?;
            let (old_start, mut old_left) = parse_range(old)?;
            let (_, mut new_left) = parse_range(new)?;
            let mut h = Hunk {
                old_start,
                ..Default::default()
            };
            i += 1;
            while i < lines.len() && (old_left > 0 || new_left > 0) {
                let l = lines[i];
                let (c, text) = match l.chars().next() {
                    Some(c @ (' ' | '-' | '+')) => (c, &l[1..]),
                    // Some tools strip the space from blank context lines.
                    None if i + 1 < lines.len() => (' ', ""),
                    Some('\\') => {
                        // "\ No newline at end of file" for the line before it.
                        match h.lines.last().map(|x| x.0) {
                            Some('-') => h.old_no_eol = true,
                            Some('+') => h.new_no_eol = true,
                            _ => {
                                h.old_no_eol = true;
                                h.new_no_eol = true;
                            }
                        }
                        i += 1;
                        continue;
                    }
                    _ => return Err(format!("line {}: unexpected line inside hunk", i + 1)),
                };
                match c {
                    ' ' => {
                        old_left = old_left.saturating_sub(1);
                        new_left = new_left.saturating_sub(1);
                    }
                    '-' => old_left = old_left.saturating_sub(1),
                    _ => new_left = new_left.saturating_sub(1),
                }
                h.lines.push((c, text.to_string()));
                i += 1;
            }
            if old_left > 0 || new_left > 0 {
                return Err("hunk is shorter than its header says".into());
            }
            // "\ No newline at end of file" markers right after the hunk body.
            while i < lines.len() && lines[i].starts_with('\\') {
                // Applies to the line before it.
                let prev = h.lines.last().map_or(' ', |x| x.0);
                match prev {
                    '-' => h.old_no_eol = true,
                    '+' => h.new_no_eol = true,
                    _ => {
                        h.old_no_eol = true;
                        h.new_no_eol = true;
                    }
                }
                i += 1;
            }
            f.hunks.push(h);
            continue;
        }
        i += 1;
    }
    if files.is_empty() {
        return Err("no file headers ('--- a/x' / '+++ b/x') found in patch".into());
    }
    for f in &files {
        if f.hunks.is_empty() && !(f.old.is_some() && f.new.is_none()) {
            return Err(format!(
                "{}: no hunks",
                f.new.as_deref().or(f.old.as_deref()).unwrap_or("?")
            ));
        }
    }
    Ok(files)
}

// ---------------------------------------------------------------- applying

struct Text {
    lines: Vec<String>,
    final_newline: bool,
    crlf: bool,
}

fn split(s: &str) -> Text {
    if s.is_empty() {
        return Text {
            lines: vec![],
            final_newline: false,
            crlf: false,
        };
    }
    let final_newline = s.ends_with('\n');
    let body = s.strip_suffix('\n').unwrap_or(s);
    let lines: Vec<String> = body.split('\n').map(String::from).collect();
    let cr = lines.iter().filter(|l| l.ends_with('\r')).count();
    Text {
        crlf: cr * 2 > lines.len(),
        lines,
        final_newline,
    }
}

fn join(t: &Text) -> String {
    let mut s = t.lines.join("\n");
    if t.final_newline && !t.lines.is_empty() {
        s.push('\n');
    }
    s
}

fn key(l: &str) -> &str {
    l.strip_suffix('\r').unwrap_or(l)
}

fn apply_hunks(
    original: &str,
    hunks: &[Hunk],
    path: &str,
) -> Result<(String, usize, usize), String> {
    let mut t = split(original);
    let mut delta: isize = 0;
    let mut floor = 0usize; // hunks apply in order and may not overlap
    let (mut added, mut removed) = (0, 0);
    for (n, h) in hunks.iter().enumerate() {
        let old: Vec<&str> = h
            .lines
            .iter()
            .filter(|(c, _)| *c != '+')
            .map(|(_, l)| l.as_str())
            .collect();
        let want = (h.old_start.max(1) as isize - 1 + delta).max(0) as usize;
        let want = if old.is_empty() {
            // Pure insertion: "-N,0" means after line N.
            (h.old_start as isize + delta).max(0) as usize
        } else {
            want
        };
        let fits = |p: usize| {
            p >= floor
                && p + old.len() <= t.lines.len()
                && old
                    .iter()
                    .enumerate()
                    .all(|(k, l)| key(&t.lines[p + k]) == key(l))
        };
        let mut found = None;
        if old.is_empty() {
            if want >= floor && want <= t.lines.len() {
                found = Some(want);
            }
        } else {
            let span = t.lines.len();
            for d in 0..=span {
                if want >= d && fits(want - d) {
                    found = Some(want - d);
                    break;
                }
                if fits(want + d) {
                    found = Some(want + d);
                    break;
                }
                if want < d && want + d > span {
                    break;
                }
            }
        }
        let Some(pos) = found else {
            let near = t
                .lines
                .get(want)
                .map_or_else(|| "<end of file>".into(), |l| key(l).to_string());
            return Err(format!(
                "{path}: hunk {} (@@ -{}) does not match the file; it changed or the patch is \
                 against another version. Line {} is now: {}",
                n + 1,
                h.old_start,
                want + 1,
                crate::util::clip_line(&near, 120)
            ));
        };
        let at_end = pos + old.len() == t.lines.len();
        let eol = if t.crlf { "\r" } else { "" };
        let mut repl = vec![];
        let mut k = pos;
        for (c, l) in &h.lines {
            match c {
                ' ' => {
                    repl.push(t.lines[k].clone());
                    k += 1;
                }
                '-' => {
                    k += 1;
                    removed += 1;
                }
                _ => {
                    repl.push(format!("{l}{eol}"));
                    added += 1;
                }
            }
        }
        let new_len = repl.len();
        t.lines.splice(pos..pos + old.len(), repl);
        if at_end && (h.old_no_eol || h.new_no_eol || old.is_empty()) {
            t.final_newline = !h.new_no_eol;
        } else if at_end
            && !t.final_newline
            && new_len > 0
            && h.lines.last().is_some_and(|x| x.0 == '+')
        {
            t.final_newline = true;
        }
        delta += new_len as isize - old.len() as isize;
        floor = pos + new_len;
    }
    Ok((join(&t), added, removed))
}

// ---------------------------------------------------------------- tools

#[derive(Deserialize)]
pub struct PatchArgs {
    patch: String,
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    expect_sha256: BTreeMap<String, String>,
    #[serde(default)]
    dry_run: bool,
}

enum Op {
    Modify,
    Create,
    Delete,
}

struct Planned {
    abs: PathBuf,
    display: String,
    op: Op,
    new: Vec<u8>,
    old: Option<(Vec<u8>, std::fs::Metadata)>,
    added: usize,
    removed: usize,
}

fn strip_ab(p: &str, other: Option<&str>) -> String {
    let ab = |s: &str| s.starts_with("a/") || s.starts_with("b/");
    if ab(p) && other.map_or(true, ab) {
        p[2..].to_string()
    } else {
        p.to_string()
    }
}

pub fn apply_patch(app: &AppState, a: PatchArgs) -> ToolResult {
    let files = parse(&a.patch).map_err(ToolError::msg)?;
    if files.len() > 500 {
        return Err(ToolError::msg("patch touches more than 500 files"));
    }
    let base = a.dir.as_deref().unwrap_or(".").trim_end_matches('/');
    let join_path = |p: &str| {
        if base == "." || base.is_empty() {
            p.to_string()
        } else {
            format!("{base}/{p}")
        }
    };
    let max = app.cfg.limits.max_write_bytes;
    let mut plan: Vec<Planned> = vec![];
    for f in &files {
        let (op, rel) = match (&f.old, &f.new) {
            (None, Some(n)) => (Op::Create, strip_ab(n, None)),
            (Some(o), None) => (Op::Delete, strip_ab(o, None)),
            (Some(o), Some(n)) => {
                let (o2, n2) = (strip_ab(o, Some(n)), strip_ab(n, Some(o)));
                if o2 != n2 {
                    return Err(ToolError::msg(format!(
                        "{o} -> {n}: renames are not supported; send delete + add"
                    )));
                }
                (Op::Modify, n2)
            }
            (None, None) => return Err(ToolError::msg("file header with /dev/null on both sides")),
        };
        let input = join_path(&rel);
        if plan.iter().any(|p| p.display == input) {
            return Err(ToolError::msg(format!("{rel} appears twice in the patch")));
        }
        let expect = a
            .expect_sha256
            .get(&rel)
            .or_else(|| a.expect_sha256.get(&input));
        match op {
            Op::Create => {
                let r = app.guard.resolve(&input, Intent::Create)?;
                if std::fs::symlink_metadata(&r.abs).is_ok() {
                    return Err(ToolError::msg(format!(
                        "{rel}: already exists (patch says new file)"
                    )));
                }
                let (text, added, _) = apply_hunks("", &f.hunks, &rel).map_err(ToolError::msg)?;
                if text.len() > max {
                    return Err(ToolError::msg(format!("{rel}: exceeds max_write_bytes")));
                }
                plan.push(Planned {
                    display: r.display(&app.guard),
                    abs: r.abs,
                    op,
                    new: text.into_bytes(),
                    old: None,
                    added,
                    removed: 0,
                });
            }
            Op::Modify | Op::Delete => {
                let r = app.guard.resolve(&input, Intent::Existing)?;
                let meta = std::fs::symlink_metadata(&r.abs).map_err(ToolError::io)?;
                if !meta.is_file() {
                    return Err(ToolError::msg(format!("{rel}: not a regular file")));
                }
                if meta.len() as usize > max * 2 {
                    return Err(ToolError::msg(format!("{rel}: too large to patch")));
                }
                let data = std::fs::read(&r.abs).map_err(ToolError::io)?;
                if let Some(e) = expect {
                    if !sha_matches(&data, e) {
                        return Err(ToolError::msg(format!(
                            "{rel}: changed since you read it (sha256 now {}); nothing written",
                            sha12(&data)
                        )));
                    }
                }
                let text = String::from_utf8(data.clone())
                    .map_err(|_| ToolError::msg(format!("{rel}: not valid UTF-8")))?;
                let (new, added, removed) = if matches!(op, Op::Delete) {
                    if f.hunks.is_empty() {
                        (vec![], 0, text.lines().count())
                    } else {
                        let (left, _, removed) =
                            apply_hunks(&text, &f.hunks, &rel).map_err(ToolError::msg)?;
                        if !left.is_empty() {
                            return Err(ToolError::msg(format!(
                                "{rel}: delete patch does not cover the whole current file"
                            )));
                        }
                        (vec![], 0, removed)
                    }
                } else {
                    let (t, ad, rm) = apply_hunks(&text, &f.hunks, &rel).map_err(ToolError::msg)?;
                    if t.len() > max {
                        return Err(ToolError::msg(format!(
                            "{rel}: result exceeds max_write_bytes"
                        )));
                    }
                    (t.into_bytes(), ad, rm)
                };
                plan.push(Planned {
                    display: r.display(&app.guard),
                    abs: r.abs,
                    op,
                    new,
                    old: Some((data, meta)),
                    added,
                    removed,
                });
            }
        }
    }

    let (ta, tr): (usize, usize) = plan
        .iter()
        .fold((0, 0), |(a, r), p| (a + p.added, r + p.removed));
    let mut out = format!(
        "{} {} file(s) (+{ta} -{tr}):\n",
        if a.dry_run { "would apply" } else { "applied" },
        plan.len()
    );
    for p in &plan {
        let tag = match p.op {
            Op::Modify => "M",
            Op::Create => "A",
            Op::Delete => "D",
        };
        let hash = if matches!(p.op, Op::Delete) {
            String::new()
        } else {
            format!(" sha256={}", sha12(&p.new))
        };
        let _ = writeln!(out, "{tag} {} +{} -{}{hash}", p.display, p.added, p.removed);
    }
    if a.dry_run {
        return Ok(out);
    }

    // Write everything; on any failure undo what was already written.
    let mut done: Vec<&Planned> = vec![];
    for p in &plan {
        let res = match p.op {
            Op::Modify => write_atomic(&p.abs, &p.new, p.old.as_ref().map(|o| &o.1)),
            Op::Create => create(app, p),
            Op::Delete => std::fs::remove_file(&p.abs).map_err(ToolError::io),
        };
        if let Err(e) = res {
            for d in done.iter().rev() {
                let _ = if let Op::Create = d.op {
                    std::fs::remove_file(&d.abs).map_err(ToolError::io)
                } else {
                    let (data, meta) = d.old.as_ref().unwrap();
                    write_atomic(&d.abs, data, Some(meta))
                };
            }
            let msg = match e {
                ToolError::Msg(m) | ToolError::Output(m) => m,
            };
            return Err(ToolError::msg(format!(
                "{}: {msg}; earlier files in this patch were restored",
                p.display
            )));
        }
        done.push(p);
    }
    Ok(out)
}

fn create(app: &AppState, p: &Planned) -> Result<(), ToolError> {
    if let Some(parent) = p.abs.parent() {
        std::fs::create_dir_all(parent).map_err(ToolError::io)?;
        let canon = std::fs::canonicalize(parent).map_err(ToolError::io)?;
        if !app
            .guard
            .allowed_abs(&canon.join(p.abs.file_name().unwrap_or_default()))
        {
            return Err(ToolError::msg("path is outside the workspace roots"));
        }
    }
    write_atomic(&p.abs, &p.new, None)
}

#[derive(Deserialize)]
pub struct HashArgs {
    paths: Vec<String>,
}

pub fn hash_files(app: &AppState, a: HashArgs) -> ToolResult {
    if a.paths.len() > 500 {
        return Err(ToolError::msg("at most 500 paths"));
    }
    let mut out = String::new();
    for p in &a.paths {
        let line = match app.guard.resolve(p, Intent::Existing) {
            Ok(r) => match std::fs::metadata(&r.abs) {
                Ok(m) if m.is_file() && m.len() <= app.cfg.limits.max_file_bytes => {
                    match std::fs::read(&r.abs) {
                        Ok(d) => format!(
                            "{} {:>8} {}",
                            sha12(&d),
                            human_size(m.len()),
                            r.display(&app.guard)
                        ),
                        Err(e) => format!("error        {p}: {e}"),
                    }
                }
                Ok(m) if m.is_file() => format!("too-large    {p} ({})", human_size(m.len())),
                Ok(_) => format!("not-a-file   {p}"),
                Err(_) => format!("missing      {p}"),
            },
            Err(e) => format!("denied       {p}: {e}"),
        };
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(orig: &str, patch: &str) -> Result<String, String> {
        let f = parse(patch)?;
        apply_hunks(orig, &f[0].hunks, "f").map(|x| x.0)
    }

    #[test]
    fn applies_with_offset() {
        let orig = "a\nb\nc\nd\ne\n";
        let p = "--- a/f\n+++ b/f\n@@ -5,3 +5,3 @@\n b\n-c\n+C\n d\n";
        assert_eq!(apply(orig, p).unwrap(), "a\nb\nC\nd\ne\n");
    }

    #[test]
    fn rejects_conflict() {
        let p = "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n a\n-x\n+y\n";
        assert!(apply("a\nb\n", p).unwrap_err().contains("does not match"));
    }

    #[test]
    fn multiple_hunks_and_crlf() {
        let orig = "l1\r\nl2\r\nl3\r\nl4\r\nl5\r\nl6\r\n";
        let p =
            "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n-l1\n+L1\n l2\n@@ -5,2 +5,3 @@\n l5\n+new\n l6\n";
        assert_eq!(
            apply(orig, p).unwrap(),
            "L1\r\nl2\r\nl3\r\nl4\r\nl5\r\nnew\r\nl6\r\n"
        );
    }

    #[test]
    fn no_newline_markers() {
        let p = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n";
        assert_eq!(apply("a", p).unwrap(), "b\n");
        let p = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n\\ No newline at end of file\n";
        assert_eq!(apply("a\n", p).unwrap(), "b");
    }

    #[test]
    fn new_file_and_insert() {
        let p = "--- /dev/null\n+++ b/n\n@@ -0,0 +1,2 @@\n+x\n+y\n";
        assert_eq!(apply("", p).unwrap(), "x\ny\n");
        let p = "--- a/f\n+++ b/f\n@@ -1,0 +2 @@\n+mid\n";
        assert_eq!(apply("a\nb\n", p).unwrap(), "a\nmid\nb\n");
    }

    #[test]
    fn rejects_rename_and_binary() {
        assert!(parse("diff --git a/x b/y\nrename from x\nrename to y\n").is_err());
        assert!(parse("diff --git a/x b/x\nBinary files a/x and b/x differ\n").is_err());
    }

    /// Round-trip against real `git diff` output (skipped if git is missing).
    #[test]
    fn applies_real_git_diff() {
        use std::process::Command;
        let d = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            Command::new("git")
                .args(args)
                .current_dir(d.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
        };
        if git(&["init", "-q"]).is_err() {
            return;
        }
        let orig: String = (1..=120).map(|i| format!("line {i}\n")).collect();
        let tail = "last line without newline";
        let orig = format!("{orig}{tail}");
        std::fs::write(d.path().join("f.txt"), &orig).unwrap();
        git(&["add", "."]).unwrap();
        let mut new = orig.replace("line 3\n", "line three\nextra\n");
        new = new.replace("line 60\n", "");
        new = new.replace("line 100\n", "line 100\ninserted\n");
        new = new.replace(tail, "changed tail\n");
        std::fs::write(d.path().join("f.txt"), &new).unwrap();
        let out = git(&["diff", "--no-color"]).unwrap();
        let diff = String::from_utf8(out.stdout).unwrap();
        assert!(diff.contains("No newline"), "{diff}");
        assert_eq!(apply(&orig, &diff).unwrap(), new);
    }
}
