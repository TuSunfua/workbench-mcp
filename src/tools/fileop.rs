//! `file_op`: move, copy, delete and mkdir.

use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use serde::Deserialize;

use super::fs::{make_parent, rename_noreplace};
use super::ToolCtx;
use super::{ToolError, ToolResult};
use crate::policy::path::{Intent, Resolved};
use crate::util::human_size;

/// Most entries a directory move, copy or delete may hold.
const MAX_ENTRIES: usize = 1_000_000;

#[derive(Deserialize)]
pub struct FileOpArgs {
    action: String,
    path: String,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    recursive: bool,
}

pub fn file_op(app: &ToolCtx, a: FileOpArgs) -> ToolResult {
    match a.action.as_str() {
        "mkdir" => mkdir(app, &a.path),
        "delete" => delete(app, &a.path, a.recursive),
        "move" | "copy" => {
            let to =
                a.to.as_deref()
                    .ok_or_else(|| ToolError::msg(format!("{} needs 'to'", a.action)))?;
            if a.action == "move" {
                move_path(app, &a.path, to, a.overwrite)
            } else {
                copy(app, &a.path, to, a.overwrite)
            }
        }
        other => Err(ToolError::msg(format!(
            "unknown action '{other}' (move, copy, delete, mkdir)"
        ))),
    }
}

fn show(app: &ToolCtx, r: &Resolved) -> String {
    r.display(&app.view.guard)
}

/// What a directory tree holds, after checking every entry is allowed.
struct Tree {
    files: usize,
    dirs: usize,
    bytes: u64,
    links: usize,
}

fn scan(app: &ToolCtx, root: &Path) -> Result<Tree, ToolError> {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(app.cfg.limits.walk_budget_secs);
    let mut t = Tree {
        files: 0,
        dirs: 0,
        bytes: 0,
        links: 0,
    };
    let walker = WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .build();
    for (n, entry) in walker.enumerate() {
        let entry = entry.map_err(|e| ToolError::msg(format!("cannot read the tree: {e}")))?;
        if n >= MAX_ENTRIES || std::time::Instant::now() > deadline {
            return Err(ToolError::msg(
                "directory is too large for one operation; split it",
            ));
        }
        let p = entry.path();
        if !app.view.guard.allowed_abs(p) {
            return Err(ToolError::msg(format!(
                "{} holds a protected entry ({}); refused",
                app.view.guard.display_abs(root),
                app.view.guard.display_abs(p)
            )));
        }
        match entry.file_type() {
            Some(ft) if ft.is_symlink() => t.links += 1,
            Some(ft) if ft.is_dir() => t.dirs += 1,
            Some(ft) if ft.is_file() => {
                t.files += 1;
                t.bytes += entry.metadata().map_or(0, |m| m.len());
            }
            _ => {
                return Err(ToolError::msg(format!(
                    "{} is a special file; refused",
                    app.view.guard.display_abs(p)
                )))
            }
        }
    }
    Ok(t)
}

fn mkdir(app: &ToolCtx, path: &str) -> ToolResult {
    let r = app.view.guard.resolve(path, Intent::Create)?;
    app.view.guard.check_write(r.root)?;
    match std::fs::symlink_metadata(&r.abs) {
        Ok(m) if m.is_dir() => return Ok(format!("{}/ already exists", show(app, &r))),
        Ok(_) => return Err(ToolError::msg("exists and is not a directory")),
        Err(_) => {}
    }
    make_parent(&app.view.guard, &r.abs)?;
    std::fs::create_dir(&r.abs).map_err(ToolError::io)?;
    Ok(format!("created {}/", show(app, &r)))
}

fn delete(app: &ToolCtx, path: &str, recursive: bool) -> ToolResult {
    let r = app.view.guard.resolve_entry(path, Intent::Existing)?;
    app.view.guard.check_write(r.root)?;
    let meta = std::fs::symlink_metadata(&r.abs).map_err(ToolError::io)?;
    if !meta.is_dir() {
        std::fs::remove_file(&r.abs).map_err(ToolError::io)?;
        let what = if meta.file_type().is_symlink() {
            "symlink".to_string()
        } else {
            human_size(meta.len())
        };
        return Ok(format!("deleted {} ({what})", show(app, &r)));
    }
    let t = scan(app, &r.abs)?;
    if t.files + t.links + t.dirs > 1 && !recursive {
        return Err(ToolError::msg(format!(
            "directory is not empty ({} files, {} dirs); set recursive=true",
            t.files,
            t.dirs - 1
        )));
    }
    // Rename aside first: the directory disappears at once, and a failure
    // while removing it leaves nothing half-deleted under its name.
    let aside = sibling(&r.abs, "wbdel");
    rename_noreplace(&r.abs, &aside).map_err(ToolError::io)?;
    std::fs::remove_dir_all(&aside).map_err(ToolError::io)?;
    Ok(format!(
        "deleted {}/ ({} files, {} dirs, {})",
        show(app, &r),
        t.files + t.links,
        t.dirs - 1,
        human_size(t.bytes)
    ))
}

/// Source must exist, target is checked by the guard and must not exist
/// unless `overwrite` replaces a file with a file.
fn endpoints(
    app: &ToolCtx,
    path: &str,
    to: &str,
    overwrite: bool,
) -> Result<(Resolved, Resolved, std::fs::Metadata), ToolError> {
    let src = app.view.guard.resolve_entry(path, Intent::Existing)?;
    let dst = app.view.guard.resolve_entry(to, Intent::Create)?;
    app.view.guard.check_write(dst.root)?;
    if src.abs == dst.abs {
        return Err(ToolError::msg("source and target are the same"));
    }
    if dst.abs.starts_with(&src.abs) {
        return Err(ToolError::msg("cannot put a directory inside itself"));
    }
    let meta = std::fs::symlink_metadata(&src.abs).map_err(ToolError::io)?;
    if let Ok(m) = std::fs::symlink_metadata(&dst.abs) {
        if !overwrite {
            return Err(ToolError::msg(format!(
                "{} already exists; set overwrite=true to replace a file",
                show(app, &dst)
            )));
        }
        if m.is_dir() || meta.is_dir() {
            return Err(ToolError::msg(
                "overwrite replaces files only; delete the directory first",
            ));
        }
    }
    make_parent(&app.view.guard, &dst.abs)?;
    Ok((src, dst, meta))
}

fn move_path(app: &ToolCtx, path: &str, to: &str, overwrite: bool) -> ToolResult {
    let (src, dst, meta) = endpoints(app, path, to, overwrite)?;
    app.view.guard.check_write(src.root)?;
    let summary = if meta.is_dir() {
        let t = scan(app, &src.abs)?;
        format!("{} files", t.files + t.links)
    } else {
        human_size(meta.len())
    };
    let res = if overwrite {
        std::fs::rename(&src.abs, &dst.abs)
    } else {
        rename_noreplace(&src.abs, &dst.abs)
    };
    match res {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            if meta.is_dir() {
                return Err(ToolError::msg(
                    "the target is on another filesystem; copy, then delete the source",
                ));
            }
            copy_file(&src.abs, &dst.abs, overwrite)?;
            std::fs::remove_file(&src.abs).map_err(ToolError::io)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(ToolError::msg("target appeared meanwhile; nothing moved"))
        }
        Err(e) => return Err(ToolError::io(e)),
    }
    Ok(format!(
        "moved {}{} -> {} ({summary})",
        show(app, &src),
        if meta.is_dir() { "/" } else { "" },
        show(app, &dst)
    ))
}

fn copy(app: &ToolCtx, path: &str, to: &str, overwrite: bool) -> ToolResult {
    let (src, dst, meta) = endpoints(app, path, to, overwrite)?;
    if meta.file_type().is_symlink() {
        return Err(ToolError::msg(
            "source is a symlink; copy its target instead",
        ));
    }
    if !meta.is_dir() && !meta.is_file() {
        return Err(ToolError::msg("not a regular file"));
    }
    let budget = app.cfg.limits.search_scan_mb.saturating_mul(1024 * 1024);
    if !meta.is_dir() {
        if meta.len() > budget {
            return Err(ToolError::msg("file is too large to copy"));
        }
        copy_file(&src.abs, &dst.abs, overwrite)?;
        return Ok(format!(
            "copied {} -> {} ({})",
            show(app, &src),
            show(app, &dst),
            human_size(meta.len())
        ));
    }
    let t = scan(app, &src.abs)?;
    if t.bytes > budget {
        return Err(ToolError::msg(format!(
            "directory holds {}, over the copy limit of {}",
            human_size(t.bytes),
            human_size(budget)
        )));
    }
    let aside = sibling(&dst.abs, "wbcopy");
    let built = copy_tree(&src.abs, &aside).and_then(|()| {
        rename_noreplace(&aside, &dst.abs).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                ToolError::msg("target appeared meanwhile; nothing copied")
            }
            _ => ToolError::io(e),
        })
    });
    if let Err(e) = built {
        let _ = std::fs::remove_dir_all(&aside);
        return Err(e);
    }
    let skipped = if t.links > 0 {
        format!("; {} symlinks not copied", t.links)
    } else {
        String::new()
    };
    Ok(format!(
        "copied {}/ -> {}/ ({} files, {}{skipped})",
        show(app, &src),
        show(app, &dst),
        t.files,
        human_size(t.bytes)
    ))
}

/// Copy one regular file, keeping its mode; replaces only with `overwrite`.
fn copy_file(src: &Path, dst: &Path, overwrite: bool) -> Result<(), ToolError> {
    let tmp = sibling(dst, "wbtmp");
    if let Err(e) = copy_plain(src, &tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let res = if overwrite {
        std::fs::rename(&tmp, dst).map_err(ToolError::io)
    } else {
        std::fs::hard_link(&tmp, dst).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => ToolError::msg("target appeared meanwhile"),
            _ => ToolError::io(e),
        })
    };
    let _ = std::fs::remove_file(&tmp);
    res
}

/// Recreate `src` at `dst` (which must not exist): directories and regular
/// files with their modes; symlinks are left out.
fn copy_tree(src: &Path, dst: &Path) -> Result<(), ToolError> {
    std::fs::create_dir(dst).map_err(ToolError::io)?;
    let walker = WalkBuilder::new(src)
        .standard_filters(false)
        .follow_links(false)
        .build();
    for entry in walker {
        let entry = entry.map_err(|e| ToolError::msg(format!("cannot read the tree: {e}")))?;
        let rel = entry.path().strip_prefix(src).unwrap_or(entry.path());
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target: PathBuf = dst.join(rel);
        match entry.file_type() {
            Some(ft) if ft.is_dir() => std::fs::create_dir(&target).map_err(ToolError::io)?,
            Some(ft) if ft.is_file() => copy_plain(entry.path(), &target)?,
            _ => {}
        }
    }
    Ok(())
}

/// Copy a file's bytes and permission bits, but never setuid/setgid/sticky.
fn copy_plain(src: &Path, dst: &Path) -> Result<(), ToolError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::copy(src, dst)
        .and_then(|_| std::fs::metadata(dst))
        .map_err(ToolError::io)?
        .permissions()
        .mode();
    if mode & 0o7000 != 0 {
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode & 0o777))
            .map_err(ToolError::io)?;
    }
    Ok(())
}

/// A hidden, unique name next to `p`.
fn sibling(p: &Path, tag: &str) -> PathBuf {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("x");
    p.with_file_name(format!(".{name}.{tag}{}", crate::util::random_token(6)))
}
