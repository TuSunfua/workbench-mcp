//! `apply_patch`: apply a multi-file unified diff atomically, and `hash_files`.
//!
//! Why a diff: an agent that edits in its own sandbox (where it can build and
//! test) only needs to send what changed. A diff is a fraction of the tokens
//! of whole-file writes, and its context lines double as a conflict check:
//! if the owner changed those lines meanwhile, the hunk no longer matches and
//! nothing is written. `expect_sha256` adds an exact check per file.
//! Renames (`rename from`/`rename to`, as `git diff -M` writes them) cost a
//! few lines instead of a delete plus a full re-add.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::fs::{create_new, make_parent, rename_noreplace, write_atomic};
use super::{ToolError, ToolResult};
use crate::policy::path::Intent;
use crate::server::AppState;
use crate::util::human_size;

/// 12 hex digits of SHA-256: enough to spot a changed file.
pub fn sha12(data: &[u8]) -> String {
    crate::util::sha256_hex(data, 6)
}

/// Does `data` match an `expect_sha256` prefix (at least 8 hex digits)?
pub fn sha_matches(data: &[u8], expect: &str) -> bool {
    let e = expect.trim().to_lowercase();
    e.len() >= 8 && crate::util::sha256_hex(data, 32).starts_with(&e)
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
    /// From `rename from`/`rename to`: paths are repo-relative as written
    /// (no `a/` `b/` prefixes); hunks, if any, change the content too.
    pub rename: bool,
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
    // `rename from` seen, waiting for `rename to`.
    let mut rename_from: Option<String> = None;
    // The last file is a rename whose `---`/`+++` header may still follow.
    let mut rename_open = false;
    while i < lines.len() {
        let l = lines[i];
        if l.starts_with("diff --git ") {
            rename_open = false;
        }
        if l.starts_with("copy from ") {
            return Err("copies are not supported; add the new file instead".into());
        }
        if l.starts_with("Binary files ") || l.starts_with("GIT binary patch") {
            return Err("binary diffs are not supported".into());
        }
        if let Some(p) = l.strip_prefix("rename from ") {
            rename_from = Some(unquote(p)?);
            i += 1;
            continue;
        }
        if let Some(p) = l.strip_prefix("rename to ") {
            let from = rename_from
                .take()
                .ok_or_else(|| format!("line {}: 'rename to' without 'rename from'", i + 1))?;
            files.push(FilePatch {
                old: Some(from),
                new: Some(unquote(p)?),
                hunks: vec![],
                rename: true,
            });
            rename_open = true;
            i += 1;
            continue;
        }
        if let Some(rest) = l.strip_prefix("--- ") {
            let next = lines.get(i + 1).copied().unwrap_or("");
            let Some(new_rest) = next.strip_prefix("+++ ") else {
                return Err(format!("line {}: '---' not followed by '+++'", i + 1));
            };
            let (old, new) = (header_path(rest)?, header_path(new_rest)?);
            // A rename with changes: this header belongs to the rename.
            let same = |h: &Option<String>, p: &Option<String>| match (h, p) {
                (Some(h), Some(p)) => h == p || h.get(2..) == Some(p.as_str()),
                _ => false,
            };
            let joins_rename = rename_open
                && files
                    .last()
                    .is_some_and(|f| same(&old, &f.old) && same(&new, &f.new));
            rename_open = false;
            if !joins_rename {
                files.push(FilePatch {
                    old,
                    new,
                    ..Default::default()
                });
            }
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
    if rename_from.is_some() {
        return Err("'rename from' without 'rename to'".into());
    }
    if files.is_empty() {
        return Err("no file headers ('--- a/x' / '+++ b/x') found in patch".into());
    }
    for f in &files {
        if f.hunks.is_empty() && !f.rename && !(f.old.is_some() && f.new.is_none()) {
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
    /// Move `from` to `abs`; `new` holds the content only when hunks change it.
    Rename {
        from: PathBuf,
        from_display: String,
        changed: bool,
    },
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
    if ab(p) && other.is_none_or(ab) {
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
    // Every path the patch touches (both sides of a rename), once.
    let mut seen: Vec<String> = vec![];
    for f in &files {
        if f.rename {
            let (from, to) = (f.old.as_deref().unwrap(), f.new.as_deref().unwrap());
            let (from_in, to_in) = (join_path(from), join_path(to));
            for p in [&from_in, &to_in] {
                if seen.contains(p) {
                    return Err(ToolError::msg(format!("{p} appears twice in the patch")));
                }
                seen.push(p.clone());
            }
            plan.push(plan_rename(app, &a, f, (from, &from_in), (to, &to_in))?);
            continue;
        }
        let (op, rel) = match (&f.old, &f.new) {
            (None, Some(n)) => (Op::Create, strip_ab(n, None)),
            (Some(o), None) => (Op::Delete, strip_ab(o, None)),
            (Some(o), Some(n)) => {
                let (o2, n2) = (strip_ab(o, Some(n)), strip_ab(n, Some(o)));
                if o2 != n2 {
                    return Err(ToolError::msg(format!(
                        "{o} -> {n}: a rename needs 'rename from {o2}' and 'rename to {n2}' lines \
                         (git diff -M writes them)"
                    )));
                }
                (Op::Modify, n2)
            }
            (None, None) => return Err(ToolError::msg("file header with /dev/null on both sides")),
        };
        let input = join_path(&rel);
        if seen.contains(&input) {
            return Err(ToolError::msg(format!("{rel} appears twice in the patch")));
        }
        seen.push(input.clone());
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
                let text = std::str::from_utf8(&data)
                    .map_err(|_| ToolError::msg(format!("{rel}: not valid UTF-8")))?;
                let (new, added, removed) = if matches!(op, Op::Delete) {
                    if f.hunks.is_empty() {
                        (vec![], 0, text.lines().count())
                    } else {
                        let (left, _, removed) =
                            apply_hunks(text, &f.hunks, &rel).map_err(ToolError::msg)?;
                        if !left.is_empty() {
                            return Err(ToolError::msg(format!(
                                "{rel}: delete patch does not cover the whole current file"
                            )));
                        }
                        (vec![], 0, removed)
                    }
                } else {
                    let (t, ad, rm) = apply_hunks(text, &f.hunks, &rel).map_err(ToolError::msg)?;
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
            Op::Rename { .. } => unreachable!("renames are planned above"),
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
        let (tag, from, hash) = match &p.op {
            Op::Modify | Op::Create => ("M", String::new(), true),
            Op::Delete => ("D", String::new(), false),
            Op::Rename {
                from_display,
                changed,
                ..
            } => ("R", format!("{from_display} -> "), *changed),
        };
        let tag = if matches!(p.op, Op::Create) { "A" } else { tag };
        let hash = if hash {
            format!(" sha256={}", sha12(&p.new))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{tag} {from}{} +{} -{}{hash}",
            p.display, p.added, p.removed
        );
    }
    if a.dry_run {
        return Ok(out);
    }

    // Write everything; on any failure undo what was already written.
    let mut done: Vec<&Planned> = vec![];
    for p in &plan {
        let res = match &p.op {
            Op::Modify => write_atomic(&p.abs, &p.new, p.old.as_ref().map(|o| &o.1)),
            Op::Create => create_new(&app.guard, &p.abs, &p.new, None),
            Op::Delete => std::fs::remove_file(&p.abs).map_err(ToolError::io),
            Op::Rename { from, changed, .. } => rename(app, p, from, *changed),
        };
        if let Err(e) = res {
            for d in done.iter().rev() {
                let _ = match &d.op {
                    Op::Create => std::fs::remove_file(&d.abs).map_err(ToolError::io),
                    Op::Rename { from, changed, .. } => undo_rename(d, from, *changed),
                    Op::Modify | Op::Delete => {
                        let (data, meta) = d.old.as_ref().unwrap();
                        write_atomic(&d.abs, data, Some(meta))
                    }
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
    // Like git: a directory emptied by a delete or a rename goes too.
    for p in &plan {
        match &p.op {
            Op::Delete => prune_empty_dirs(app, &p.abs),
            Op::Rename { from, .. } => prune_empty_dirs(app, from),
            Op::Modify | Op::Create => {}
        }
    }
    Ok(out)
}

/// Remove the now-empty parent directories of `abs`, never a root itself.
fn prune_empty_dirs(app: &AppState, abs: &Path) {
    let roots = app.guard.roots();
    let mut dir = abs.parent();
    while let Some(d) = dir {
        if roots.iter().any(|(_, r)| r == d)
            || !app.guard.allowed_abs(d)
            || std::fs::remove_dir(d).is_err()
        {
            break;
        }
        dir = d.parent();
    }
}

/// Plan one `rename from`/`rename to` entry: both paths pass the guard, the
/// source is a regular file, the target does not exist yet.
fn plan_rename(
    app: &AppState,
    a: &PatchArgs,
    f: &FilePatch,
    (from, from_in): (&str, &str),
    (to, to_in): (&str, &str),
) -> Result<Planned, ToolError> {
    let src = app.guard.resolve_entry(from_in, Intent::Existing)?;
    let dst = app.guard.resolve_entry(to_in, Intent::Create)?;
    if src.abs == dst.abs {
        return Err(ToolError::msg(format!("{from}: renamed to itself")));
    }
    let meta = std::fs::symlink_metadata(&src.abs).map_err(ToolError::io)?;
    if !meta.is_file() {
        return Err(ToolError::msg(format!("{from}: not a regular file")));
    }
    if std::fs::symlink_metadata(&dst.abs).is_ok() {
        return Err(ToolError::msg(format!("{to}: already exists")));
    }
    let expect = [from, from_in, to, to_in]
        .iter()
        .find_map(|k| a.expect_sha256.get(*k));
    let changed = !f.hunks.is_empty();
    let max = app.cfg.limits.max_write_bytes;
    // A pure rename never reads the file unless a hash check asks for it.
    let (new, old, added, removed) = if changed || expect.is_some() {
        if meta.len() as usize > max * 2 {
            return Err(ToolError::msg(format!("{from}: too large to patch")));
        }
        let data = std::fs::read(&src.abs).map_err(ToolError::io)?;
        if let Some(e) = expect {
            if !sha_matches(&data, e) {
                return Err(ToolError::msg(format!(
                    "{from}: changed since you read it (sha256 now {}); nothing written",
                    sha12(&data)
                )));
            }
        }
        if changed {
            let text = std::str::from_utf8(&data)
                .map_err(|_| ToolError::msg(format!("{from}: not valid UTF-8")))?;
            let (t, ad, rm) = apply_hunks(text, &f.hunks, from).map_err(ToolError::msg)?;
            if t.len() > max {
                return Err(ToolError::msg(format!(
                    "{to}: result exceeds max_write_bytes"
                )));
            }
            (t.into_bytes(), Some((data, meta)), ad, rm)
        } else {
            (vec![], Some((data, meta)), 0, 0)
        }
    } else {
        (vec![], Some((vec![], meta)), 0, 0)
    };
    Ok(Planned {
        display: dst.display(&app.guard),
        abs: dst.abs,
        op: Op::Rename {
            from_display: src.display(&app.guard),
            from: src.abs,
            changed,
        },
        new,
        old,
        added,
        removed,
    })
}

/// Move `from` to `p.abs` without replacing anything. A pure rename is one
/// rename(2) (same inode, mode and timestamps); across filesystems, or with
/// changed content, the new file is written and the old one removed.
fn rename(app: &AppState, p: &Planned, from: &Path, changed: bool) -> Result<(), ToolError> {
    let meta = p.old.as_ref().map(|o| &o.1);
    if changed {
        create_new(&app.guard, &p.abs, &p.new, meta)?;
    } else {
        make_parent(&app.guard, &p.abs)?;
        match rename_noreplace(from, &p.abs) {
            Ok(()) => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ToolError::msg("target appeared meanwhile"))
            }
            Err(e) => return Err(ToolError::io(e)),
        }
        let len = meta.map_or(0, std::fs::Metadata::len);
        if len as usize > app.cfg.limits.max_write_bytes * 2 {
            return Err(ToolError::msg("too large to move across filesystems"));
        }
        let data = std::fs::read(from).map_err(ToolError::io)?;
        create_new(&app.guard, &p.abs, &data, meta)?;
    }
    if let Err(e) = std::fs::remove_file(from) {
        let _ = std::fs::remove_file(&p.abs);
        return Err(ToolError::io(e));
    }
    Ok(())
}

/// Put a renamed file back at `from` and remove the new path.
fn undo_rename(p: &Planned, from: &Path, changed: bool) -> Result<(), ToolError> {
    if std::fs::symlink_metadata(from).is_ok() {
        return std::fs::remove_file(&p.abs).map_err(ToolError::io);
    }
    match (&p.old, changed) {
        (Some((data, meta)), true) => write_atomic(from, data, Some(meta))?,
        // Pure rename: the new path holds the very same file.
        _ => {
            if rename_noreplace(&p.abs, from).is_ok() {
                return Ok(());
            }
            std::fs::copy(&p.abs, from).map_err(ToolError::io)?;
        }
    }
    std::fs::remove_file(&p.abs).map_err(ToolError::io)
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
    fn rejects_binary() {
        assert!(parse("diff --git a/x b/x\nBinary files a/x and b/x differ\n").is_err());
    }

    #[test]
    fn parses_renames() {
        // Pure rename, then a hand-written rename followed by an unrelated file.
        let f = parse(
            "diff --git a/x y b/z\nsimilarity index 100%\nrename from \"x y\"\nrename to z\n\
             rename from p\nrename to q\n--- a/other\n+++ b/other\n@@ -1 +1 @@\n-a\n+b\n",
        )
        .unwrap();
        assert_eq!(f.len(), 3);
        assert!(f[0].rename && f[0].hunks.is_empty());
        assert_eq!(
            (f[0].old.as_deref(), f[0].new.as_deref()),
            (Some("x y"), Some("z"))
        );
        assert!(f[1].rename && f[1].hunks.is_empty());
        assert!(!f[2].rename && f[2].hunks.len() == 1);
        assert!(parse("rename from a\n").unwrap_err().contains("rename to"));
        assert!(parse("rename to a\n").unwrap_err().contains("rename from"));
        assert!(parse("copy from a\ncopy to b\n")
            .unwrap_err()
            .contains("copies"));
    }

    /// `git diff -M` output for a moved and edited file (skipped without git).
    #[test]
    fn real_git_rename_with_changes() {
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
        let orig: String = (1..=40).map(|i| format!("line {i}\n")).collect();
        std::fs::create_dir(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/old.rs"), &orig).unwrap();
        git(&["add", "."]).unwrap();
        git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "i",
        ])
        .unwrap();
        std::fs::create_dir(d.path().join("lib")).unwrap();
        std::fs::rename(d.path().join("src/old.rs"), d.path().join("lib/new.rs")).unwrap();
        let new = orig.replace("line 20\n", "line twenty\n");
        std::fs::write(d.path().join("lib/new.rs"), &new).unwrap();
        git(&["add", "-A"]).unwrap();
        let out = git(&["diff", "--cached", "-M", "--no-color"]).unwrap();
        let diff = String::from_utf8(out.stdout).unwrap();
        assert!(diff.contains("rename from src/old.rs"), "{diff}");
        let f = parse(&diff).unwrap();
        assert_eq!(f.len(), 1, "{diff}");
        assert!(f[0].rename);
        assert_eq!(f[0].new.as_deref(), Some("lib/new.rs"));
        assert_eq!(apply_hunks(&orig, &f[0].hunks, "f").unwrap().0, new);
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
