//! File tools: list_dir, read_file, find_files, file_info, edit_file, write_file.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::Deserialize;

use super::ToolCtx;
use super::{ToolError, ToolResult};
use crate::policy::path::{Intent, PathError, PathGuard};
use crate::util::{clip_line, human_size};

const MAX_LINE_CHARS: usize = 2000;

#[derive(Deserialize)]
pub struct ListArgs {
    #[serde(default = "crate::util::dot")]
    path: String,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    max_entries: Option<usize>,
    #[serde(default)]
    hidden: bool,
}

/// list_dir stops counting entries beyond the listing after this many.
const MAX_COUNTED: usize = 100_000;

pub fn list_dir(app: &ToolCtx, a: ListArgs) -> ToolResult {
    let scope = super::Scope::new(app, &a.path)?;
    if scope.single().is_some_and(|p| !p.is_dir()) {
        return Err(ToolError::msg("not a directory"));
    }
    let depth = a.depth.unwrap_or(2).clamp(1, 8);
    let max = a.max_entries.unwrap_or(300).clamp(1, 5000);
    let mut out = String::new();
    let mut shown = 0usize;
    let mut total = 0usize;
    let mut capped = false;
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(app.cfg.limits.walk_budget_secs);
    let walker = scope
        .walker()
        .max_depth(Some(depth))
        .hidden(!a.hidden)
        .follow_links(false)
        .sort_by_file_name(std::cmp::Ord::cmp)
        .build();
    for entry in walker.flatten() {
        let p = entry.path();
        if entry.depth() == 0 {
            let _ = writeln!(out, "{}/", app.ws.guard.display_abs(p));
            continue;
        }
        if !app.ws.guard.allowed_abs(p) {
            continue;
        }
        total += 1;
        if shown >= max {
            // Past the listing, only count, and only up to a point.
            if total >= MAX_COUNTED || std::time::Instant::now() > deadline {
                capped = true;
                break;
            }
            continue;
        }
        shown += 1;
        let indent = "  ".repeat(entry.depth() - 1);
        let name = entry.file_name().to_string_lossy();
        let ft = entry.file_type();
        if entry.path_is_symlink() {
            let _ = writeln!(out, "{indent}  {name} -> (symlink)");
        } else if ft.is_some_and(|t| t.is_dir()) {
            let _ = writeln!(out, "{indent}  {name}/");
        } else {
            let size = entry.metadata().map_or(0, |m| m.len());
            let _ = writeln!(out, "{indent}  {name} {}", human_size(size));
        }
    }
    if total > shown {
        let more = if capped { "more than " } else { "" };
        let _ = writeln!(
            out,
            "[{shown} of {more}{total} entries shown; narrow `path` or lower `depth`]"
        );
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct ReadArgs {
    path: String,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default = "d_true")]
    line_numbers: bool,
}

fn d_true() -> bool {
    true
}

pub fn read_file(app: &ToolCtx, a: ReadArgs) -> ToolResult {
    let r = app.ws.guard.resolve(&a.path, Intent::Existing)?;
    // O_NONBLOCK so a FIFO cannot hang the call at open(); regular files
    // ignore the flag. The type check then runs on the opened file itself.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&r.abs)
        .map_err(ToolError::io)?;
    let meta = f.metadata().map_err(ToolError::io)?;
    if meta.is_dir() {
        return Err(ToolError::msg("is a directory; use list_dir"));
    }
    if !meta.is_file() {
        return Err(ToolError::msg("not a regular file"));
    }
    let lim = &app.cfg.limits;
    let offset = a.offset.unwrap_or(1).max(1);
    let limit = a
        .limit
        .unwrap_or(lim.default_read_lines)
        .clamp(1, lim.max_read_lines);
    let small = meta.len() <= lim.max_file_bytes;
    let data = if small {
        let mut d = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        f.read_to_end(&mut d).map_err(ToolError::io)?;
        Some(d)
    } else {
        None
    };
    let binary = if let Some(d) = &data {
        d[..d.len().min(8192)].contains(&0)
    } else {
        let mut head = [0u8; 8192];
        let n = f.read(&mut head).map_err(ToolError::io)?;
        f.rewind().map_err(ToolError::io)?;
        head[..n].contains(&0)
    };
    if binary {
        return Err(ToolError::msg(format!(
            "binary file ({}), not shown",
            human_size(meta.len())
        )));
    }
    // Short content hash so an edit made elsewhere can be checked with
    // apply_patch(expect_sha256=...) before it is written back.
    let hash = data
        .as_deref()
        .map(|d| format!(" sha256={}", super::patch::sha12(d)))
        .unwrap_or_default();
    let reader: Box<dyn BufRead + '_> = match &data {
        Some(d) => Box::new(std::io::Cursor::new(d.as_slice())),
        None => Box::new(BufReader::new(f)),
    };
    let mut body = String::new();
    let mut line_no = 0usize;
    let mut last_shown = 0usize;
    let mut more = false;
    let budget = lim.max_output_chars.saturating_sub(200);
    let mut bytes_read: u64 = 0;
    for line in reader.split(b'\n') {
        let line = line.map_err(ToolError::io)?;
        line_no += 1;
        bytes_read += line.len() as u64 + 1;
        if line_no < offset {
            continue;
        }
        if line_no >= offset + limit || body.len() >= budget {
            more = true;
            if !small || bytes_read > lim.max_file_bytes {
                break;
            }
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.strip_suffix('\r').unwrap_or(&text);
        let text = clip_line(text, MAX_LINE_CHARS);
        if a.line_numbers {
            let _ = writeln!(body, "{line_no}|{text}");
        } else {
            body.push_str(&text);
            body.push('\n');
        }
        last_shown = line_no;
    }
    let total = if more && !small {
        format!(">{line_no}")
    } else {
        line_no.to_string()
    };
    if last_shown == 0 {
        return Ok(format!(
            "{} has {} lines; offset {} is past the end",
            r.display(&app.ws.guard),
            total,
            offset
        ));
    }
    let mut out = format!(
        "{} lines {}-{} of {}{}\n",
        r.display(&app.ws.guard),
        offset,
        last_shown,
        total,
        hash
    );
    out.push_str(&body);
    if more {
        let _ = writeln!(out, "[more: offset={}]", last_shown + 1);
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct FindArgs {
    glob: String,
    #[serde(default = "crate::util::dot")]
    path: String,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    hidden: bool,
}

pub fn find_files(app: &ToolCtx, a: FindArgs) -> ToolResult {
    let scope = super::Scope::new(app, &a.path)?;
    let glob = super::glob_matcher(&a.glob)?;
    let max = a.max_results.unwrap_or(200).clamp(1, 5000);
    let mut out = String::new();
    let mut n = 0usize;
    let mut more = false;
    for entry in scope
        .walker()
        .hidden(!a.hidden)
        .follow_links(false)
        .sort_by_file_name(std::cmp::Ord::cmp)
        .build()
        .flatten()
    {
        let p = entry.path();
        let Ok(rel) = p.strip_prefix(scope.base(p)) else {
            continue;
        };
        if rel.as_os_str().is_empty() || !glob.is_match(rel) {
            continue;
        }
        if !app.ws.guard.allowed_abs(p) {
            continue;
        }
        if n >= max {
            more = true;
            break;
        }
        n += 1;
        out.push_str(&app.ws.guard.display_abs(p));
        if entry.file_type().is_some_and(|t| t.is_dir()) {
            out.push('/');
        }
        out.push('\n');
    }
    if n == 0 {
        return Ok("no matches".into());
    }
    if more {
        let _ = writeln!(out, "[stopped at {max} results]");
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct Edit {
    old_string: String,
    new_string: String,
    #[serde(default)]
    replace_all: bool,
}

/// One replacement inline (`old_string`/`new_string`), or several in `edits`.
#[derive(Deserialize)]
pub struct EditArgs {
    path: String,
    #[serde(default)]
    old_string: Option<String>,
    #[serde(default)]
    new_string: Option<String>,
    #[serde(default)]
    replace_all: bool,
    #[serde(default)]
    edits: Vec<Edit>,
    /// sha256 prefix from read_file/file_info: refuse if the file changed.
    #[serde(default)]
    expect_sha256: Option<String>,
}

pub fn edit_file(app: &ToolCtx, mut a: EditArgs) -> ToolResult {
    match (a.old_string.take(), a.new_string.take()) {
        (Some(old_string), Some(new_string)) => a.edits.insert(
            0,
            Edit {
                old_string,
                new_string,
                replace_all: a.replace_all,
            },
        ),
        (None, None) => {}
        _ => return Err(ToolError::msg("give both old_string and new_string")),
    }
    if a.edits.is_empty() {
        return Err(ToolError::msg("give old_string/new_string or edits"));
    }
    let r = app.ws.guard.resolve(&a.path, Intent::Existing)?;
    app.ws.guard.check_write()?;
    let meta = std::fs::metadata(&r.abs).map_err(ToolError::io)?;
    if !meta.is_file() {
        return Err(ToolError::msg("not a regular file"));
    }
    if meta.len() as usize > app.cfg.limits.max_write_bytes * 2 {
        return Err(ToolError::msg("file too large to edit"));
    }
    let data = std::fs::read(&r.abs).map_err(ToolError::io)?;
    if let Some(e) = &a.expect_sha256 {
        if !super::patch::sha_matches(&data, e) {
            return Err(ToolError::msg(format!(
                "changed since you read it (sha256 now {}); nothing written",
                super::patch::sha12(&data)
            )));
        }
    }
    let original =
        String::from_utf8(data).map_err(|_| ToolError::msg("file is not valid UTF-8"))?;
    let crlf = original.contains("\r\n");
    let before = original.lines().count();
    let mut text = original;
    let mut replaced = 0usize;
    for (i, e) in a.edits.iter().enumerate() {
        if e.old_string.is_empty() {
            return Err(ToolError::msg(format!(
                "edit {}: old_string is empty",
                i + 1
            )));
        }
        let (mut old, mut new) = (e.old_string.clone(), e.new_string.clone());
        let mut count = text.matches(&old).count();
        if count == 0 && crlf && !old.contains("\r\n") {
            old = old.replace('\n', "\r\n");
            new = new.replace("\r\n", "\n").replace('\n', "\r\n");
            count = text.matches(&old).count();
        }
        match count {
            0 => {
                return Err(ToolError::msg(format!(
                    "edit {}: old_string not found (no changes written). Re-read the file and copy the text exactly.",
                    i + 1
                )))
            }
            n if n > 1 && !e.replace_all => {
                return Err(ToolError::msg(format!(
                    "edit {}: old_string matches {n} times; add surrounding context or set replace_all (no changes written)",
                    i + 1
                )))
            }
            n => {
                text = if e.replace_all {
                    text.replace(&old, &new)
                } else {
                    text.replacen(&old, &new, 1)
                };
                replaced += n;
            }
        }
    }
    if text.len() > app.cfg.limits.max_write_bytes {
        return Err(ToolError::msg("result exceeds max_write_bytes"));
    }
    write_atomic(&r.abs, text.as_bytes(), Some(&meta))?;
    let after = text.lines().count();
    Ok(format!(
        "edited {}: {} replacement(s), lines {} -> {} sha256={}",
        r.display(&app.ws.guard),
        replaced,
        before,
        after,
        super::patch::sha12(text.as_bytes())
    ))
}

#[derive(Deserialize)]
pub struct WriteArgs {
    path: String,
    content: String,
    #[serde(default)]
    overwrite: bool,
}

pub fn write_file(app: &ToolCtx, a: WriteArgs) -> ToolResult {
    if a.content.len() > app.cfg.limits.max_write_bytes {
        return Err(ToolError::msg("content exceeds max_write_bytes"));
    }
    let r = app.ws.guard.resolve(&a.path, Intent::Create)?;
    app.ws.guard.check_write()?;
    let existing = std::fs::symlink_metadata(&r.abs).ok();
    if let Some(m) = &existing {
        if !m.is_file() {
            return Err(ToolError::msg("target exists and is not a regular file"));
        }
        if !a.overwrite {
            return Err(ToolError::msg(
                "file exists; use edit_file for changes or set overwrite=true",
            ));
        }
    }
    if let Some(parent) = r.abs.parent() {
        std::fs::create_dir_all(parent).map_err(ToolError::io)?;
        // Re-check after creating directories (a racing symlink would show up here).
        let canon = std::fs::canonicalize(parent).map_err(ToolError::io)?;
        if !app
            .ws
            .guard
            .allowed_abs(&canon.join(r.abs.file_name().unwrap_or_default()))
        {
            return Err(ToolError::msg("path is outside your projects"));
        }
    }
    write_atomic(&r.abs, a.content.as_bytes(), existing.as_ref())?;
    Ok(format!(
        "{} {} ({} lines, {})",
        if existing.is_some() {
            "overwrote"
        } else {
            "created"
        },
        r.display(&app.ws.guard),
        a.content.lines().count(),
        human_size(a.content.len() as u64)
    ))
}

pub(crate) fn write_atomic(
    path: &Path,
    data: &[u8],
    meta: Option<&std::fs::Metadata>,
) -> Result<(), ToolError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().ok_or_else(|| ToolError::msg("bad path"))?;
    let tmp = dir.join(format!(
        ".{}.wbtmp{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        crate::util::random_token(6)
    ));
    let mode = meta.map_or(0o644, |m| m.permissions().mode() & 0o777);
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map_err(ToolError::io)
}

/// Create the parent directories of `abs` and check they stayed inside the
/// roots (a racing symlink would show up here).
pub(crate) fn make_parent(guard: &PathGuard, abs: &Path) -> Result<(), ToolError> {
    if let Some(parent) = abs.parent() {
        std::fs::create_dir_all(parent).map_err(ToolError::io)?;
        let canon = std::fs::canonicalize(parent).map_err(ToolError::io)?;
        if !guard.allowed_abs(&canon.join(abs.file_name().unwrap_or_default())) {
            return Err(ToolError::msg("path is outside your projects"));
        }
    }
    Ok(())
}

/// Create a file that must not exist: temp file, then hard link (fails if it appeared meanwhile).
pub(crate) fn create_new(
    guard: &PathGuard,
    abs: &Path,
    data: &[u8],
    meta: Option<&std::fs::Metadata>,
) -> Result<(), ToolError> {
    make_parent(guard, abs)?;
    let dir = abs.parent().ok_or_else(|| ToolError::msg("bad path"))?;
    let tmp = dir.join(format!(".wbnew{}", crate::util::random_token(6)));
    write_atomic(&tmp, data, meta)?;
    let res = std::fs::hard_link(&tmp, abs);
    let _ = std::fs::remove_file(&tmp);
    res.map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => ToolError::msg("target appeared meanwhile"),
        _ => ToolError::io(e),
    })
}

/// rename(2) that never replaces `to` (link+unlink fallback for files on
/// filesystems without it).
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
    };
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: two valid NUL-terminated paths; no memory is shared.
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renamex_np(f.as_ptr(), t.as_ptr(), libc::RENAME_EXCL) };
    // SAFETY: as above.
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP)
            if std::fs::symlink_metadata(from).is_ok_and(|m| !m.is_dir()) =>
        {
            std::fs::hard_link(from, to)?;
            std::fs::remove_file(from)
        }
        _ => Err(e),
    }
}

/// Used by search: is `p` a readable, non-binary, not-too-big regular file?
pub fn read_text_for_search(guard: &PathGuard, p: &Path, max: u64) -> Option<String> {
    if !guard.allowed_abs(p) {
        return None;
    }
    let meta = std::fs::symlink_metadata(p).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let data = std::fs::read(p).ok()?;
    if data[..data.len().min(8192)].contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&data).into_owned())
}

#[derive(Deserialize)]
pub struct FileInfoArgs {
    paths: Vec<String>,
}

pub fn file_info(app: &ToolCtx, a: FileInfoArgs) -> ToolResult {
    if a.paths.len() > 500 {
        return Err(ToolError::msg("at most 500 paths"));
    }
    let mtime = |m: &std::fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or_else(|| "?".into(), |d| crate::memory::fmt_time(d.as_secs()))
    };
    let mut out = String::new();
    for p in &a.paths {
        let line = match app.ws.guard.resolve(p, Intent::Existing) {
            Ok(r) => {
                let shown = r.display(&app.ws.guard);
                match std::fs::metadata(&r.abs) {
                    Ok(m) if m.is_dir() => format!("dir          {:>8} {} {shown}/", "", mtime(&m)),
                    Ok(m) if m.is_file() && m.len() <= app.cfg.limits.max_file_bytes => {
                        match std::fs::read(&r.abs) {
                            Ok(d) => format!(
                                "{} {:>8} {} {shown}",
                                super::patch::sha12(&d),
                                human_size(m.len()),
                                mtime(&m)
                            ),
                            Err(e) => format!("error        {shown}: {e}"),
                        }
                    }
                    Ok(m) if m.is_file() => format!(
                        "too-large    {:>8} {} {shown}",
                        human_size(m.len()),
                        mtime(&m)
                    ),
                    Ok(_) => format!("special      {shown}"),
                    Err(_) => format!("missing      {p}"),
                }
            }
            Err(PathError::NotFound) => format!("missing      {p}"),
            Err(e) => format!("denied       {p}: {e}"),
        };
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}
