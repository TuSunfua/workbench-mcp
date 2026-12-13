//! Confines every path to the projects a connector was granted. See docs/architecture.md.

use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::config::DenyConfig;

/// A connector's view: the projects of its granted workspaces.
#[derive(Debug)]
pub struct PathGuard {
    roots: Vec<(String, PathBuf)>,
    /// Workspace index of each root.
    root_ws: Vec<usize>,
    /// (name, writable) per workspace.
    workspaces: Vec<(String, bool)>,
    deny: GlobSet,
    protected: Vec<PathBuf>,
}

/// One project as the guard sees it: name, canonical path, workspace index.
pub struct GuardRoot {
    pub name: String,
    pub path: PathBuf,
    pub ws: usize,
}

#[derive(Debug, Clone)]
pub struct Resolved {
    /// Canonical absolute path (or canonical ancestor + new components).
    pub abs: PathBuf,
    pub root: usize,
    /// Path relative to its root, for display.
    pub rel: PathBuf,
}

impl Resolved {
    pub fn display(&self, guard: &PathGuard) -> String {
        guard.display(self.root, &self.rel)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    /// Must exist.
    Existing,
    /// May or may not exist (write targets).
    Create,
}

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("path is outside your projects")]
    Outside,
    #[error("path is blocked by the deny list")]
    Denied,
    #[error("no such file or directory")]
    NotFound,
    #[error("unknown project '@{0}'")]
    UnknownRoot(String),
    #[error("invalid path")]
    Invalid,
    #[error("several projects fit; start the path with one of {0}")]
    PickRoot(String),
    #[error("workspace '{0}' is read-only")]
    ReadOnly(String),
    #[error("path is in another workspace than the command's cwd")]
    OtherWorkspace,
}

impl PathGuard {
    pub fn new(
        roots: Vec<GuardRoot>,
        workspaces: Vec<(String, bool)>,
        deny: &DenyConfig,
        protected: Vec<PathBuf>,
    ) -> anyhow::Result<Self> {
        let mut b = GlobSetBuilder::new();
        for p in deny.patterns.iter().chain(deny.extra.iter()) {
            let g = GlobBuilder::new(p)
                .literal_separator(true)
                .case_insensitive(true)
                .build()
                .map_err(|e| anyhow::anyhow!("bad deny pattern {p}: {e}"))?;
            b.add(g);
        }
        Ok(Self {
            root_ws: roots.iter().map(|r| r.ws).collect(),
            roots: roots.into_iter().map(|r| (r.name, r.path)).collect(),
            workspaces,
            deny: b.build()?,
            protected,
        })
    }

    pub fn workspace_of(&self, root: usize) -> usize {
        self.root_ws[root]
    }

    /// Refuse writes into a project of a read-only workspace.
    pub fn check_write(&self, root: usize) -> Result<(), PathError> {
        let (name, writable) = &self.workspaces[self.root_ws[root]];
        if *writable {
            Ok(())
        } else {
            Err(PathError::ReadOnly(name.clone()))
        }
    }

    pub fn roots(&self) -> &[(String, PathBuf)] {
        &self.roots
    }

    /// How paths are shown: plain with one root, `@name/rel` (every root
    /// alike) with several, so a shown path can always be passed back.
    pub fn display(&self, root: usize, rel: &Path) -> String {
        let r = rel.to_string_lossy();
        match (self.roots.len(), r.is_empty()) {
            (1, true) => ".".into(),
            (1, false) => r.into_owned(),
            (_, true) => format!("@{}", self.roots[root].0),
            (_, false) => format!("@{}/{r}", self.roots[root].0),
        }
    }

    /// `@a/, @b/`: every root name, for messages.
    pub fn root_names(&self) -> String {
        let names: Vec<String> = self.roots.iter().map(|(n, _)| format!("@{n}/")).collect();
        names.join(", ")
    }

    /// The root a relative path belongs to when there are several: the one
    /// where it exists, else (for a new path) the one where most of it does.
    fn pick_root(&self, rel: &str, intent: Intent) -> Result<PathBuf, PathError> {
        let mut denied = false;
        let mut cands = Vec::new();
        for (_, base) in &self.roots {
            let Some(p) = normalize(&base.join(rel)) else {
                continue;
            };
            match self.locate(&p) {
                Some((_, r)) if self.is_denied_rel(&r) || self.is_protected(&p) => denied = true,
                Some(_) => cands.push(p),
                None => {}
            }
        }
        if cands.is_empty() {
            return Err(if denied {
                PathError::Denied
            } else {
                PathError::Outside
            });
        }
        let depth = |p: &Path| {
            p.ancestors()
                .position(|a| std::fs::symlink_metadata(a).is_ok())
                .unwrap_or(usize::MAX)
        };
        let best = cands.iter().map(|p| depth(p)).min().unwrap_or(usize::MAX);
        if best > 0 && intent == Intent::Existing {
            return Err(PathError::NotFound);
        }
        let mut hits = cands.into_iter().filter(|p| depth(p) == best);
        match (hits.next(), hits.next()) {
            (Some(p), None) => Ok(p),
            _ => Err(PathError::PickRoot(self.root_names())),
        }
    }

    pub fn resolve(&self, input: &str, intent: Intent) -> Result<Resolved, PathError> {
        if input.contains('\0') {
            return Err(PathError::Invalid);
        }
        let input = if input.trim().is_empty() { "." } else { input };
        let candidate: PathBuf = if let Some(rest) = input.strip_prefix('@') {
            let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
            let (_, base) = self
                .roots
                .iter()
                .find(|(n, _)| n == name)
                .ok_or_else(|| PathError::UnknownRoot(name.to_string()))?;
            base.join(tail)
        } else if Path::new(input).is_absolute() {
            PathBuf::from(input)
        } else if let [(_, base)] = self.roots.as_slice() {
            base.join(input)
        } else {
            self.pick_root(input, intent)?
        };
        let lexical = normalize(&candidate).ok_or(PathError::Outside)?;

        let (_, req_rel) = self.locate(&lexical).ok_or(PathError::Outside)?;
        if self.is_denied_rel(&req_rel) {
            return Err(PathError::Denied);
        }

        let abs = match std::fs::canonicalize(&lexical) {
            Ok(p) => p,
            Err(_) if intent == Intent::Create => canonicalize_partial(&lexical)?,
            Err(_) => return Err(PathError::NotFound),
        };
        let (root, rel) = self.locate(&abs).ok_or(PathError::Outside)?;
        if self.is_denied_rel(&rel) || self.is_protected(&abs) {
            return Err(PathError::Denied);
        }
        Ok(Resolved { abs, root, rel })
    }

    /// Like `resolve`, but the last component is not followed: a symlink is
    /// returned as itself, so moving or deleting it never touches its target.
    /// A root itself is refused.
    pub fn resolve_entry(&self, input: &str, intent: Intent) -> Result<Resolved, PathError> {
        let t = input.trim().trim_end_matches('/');
        let (parent, name) = match t.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None if t.starts_with('@') => return Err(PathError::Invalid),
            None => (".", t),
        };
        if name.is_empty() || name == "." || name == ".." {
            return Err(PathError::Invalid);
        }
        let p = self.resolve(parent, intent)?;
        let abs = p.abs.join(name);
        let (root, rel) = self.locate(&abs).ok_or(PathError::Outside)?;
        if rel.as_os_str().is_empty() {
            return Err(PathError::Invalid);
        }
        if self.is_denied_rel(&rel) || self.is_protected(&abs) {
            return Err(PathError::Denied);
        }
        if intent == Intent::Existing && std::fs::symlink_metadata(&abs).is_err() {
            return Err(PathError::NotFound);
        }
        Ok(Resolved { abs, root, rel })
    }

    /// Which root contains `p` (longest match) and the relative remainder.
    fn locate(&self, p: &Path) -> Option<(usize, PathBuf)> {
        let mut best: Option<(usize, usize)> = None;
        for (i, (_, r)) in self.roots.iter().enumerate() {
            if p.starts_with(r) {
                let len = r.as_os_str().len();
                if best.is_none_or(|(_, l)| len > l) {
                    best = Some((i, len));
                }
            }
        }
        best.map(|(i, _)| (i, p.strip_prefix(&self.roots[i].1).unwrap().to_path_buf()))
    }

    pub fn is_denied_rel(&self, rel: &Path) -> bool {
        if rel.as_os_str().is_empty() {
            return false;
        }
        self.deny.is_match(rel)
    }

    pub fn is_protected(&self, abs: &Path) -> bool {
        self.protected.iter().any(|p| abs.starts_with(p))
    }

    /// For walkers: is this absolute (non-symlink-followed) path allowed?
    pub fn allowed_abs(&self, abs: &Path) -> bool {
        match self.locate(abs) {
            Some((_, rel)) => !self.is_denied_rel(&rel) && !self.is_protected(abs),
            None => false,
        }
    }

    /// Relative display path for an absolute path inside a root.
    pub fn display_abs(&self, abs: &Path) -> String {
        match self.locate(abs) {
            Some((i, rel)) => self.display(i, &rel),
            None => abs.display().to_string(),
        }
    }

    /// Heuristic check for command arguments that look like paths: absolute,
    /// `~`, or containing `..`. They must resolve inside a project of the
    /// cwd's workspace and not be denied.
    pub fn check_arg_path(&self, cwd: &Resolved, arg: &str) -> Result<(), PathError> {
        let value = if arg.starts_with('-') {
            match arg.split_once('=') {
                Some((_, v)) => v,
                None => return Ok(()),
            }
        } else {
            arg
        };
        let looks_like_path = value.starts_with('/')
            || value.starts_with('~')
            || value == ".."
            || value.starts_with("../")
            || value.contains("/../")
            || value.ends_with("/..");
        if value.starts_with('~') {
            return Err(PathError::Outside);
        }
        let p = if Path::new(value).is_absolute() {
            PathBuf::from(value)
        } else {
            cwd.abs.join(value)
        };
        let lexical = normalize(&p).ok_or(PathError::Outside)?;
        match self.locate(&lexical) {
            Some((root, rel)) => {
                if self.is_denied_rel(&rel) || self.is_protected(&lexical) {
                    return Err(PathError::Denied);
                }
                if self.root_ws[root] != self.root_ws[cwd.root] {
                    return Err(PathError::OtherWorkspace);
                }
                Ok(())
            }
            // Plain words ("status", "HEAD") are fine; path-looking ones must stay inside.
            None if looks_like_path => Err(PathError::Outside),
            None => Ok(()),
        }
    }
}

/// Lexically resolve `.` and `..` in an absolute path. `None` if it climbs above `/`.
pub fn normalize(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::Prefix(_) => return None,
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || out.as_os_str().is_empty() {
                    return None;
                }
            }
            Component::Normal(n) => out.push(n),
        }
    }
    if !out.is_absolute() {
        return None;
    }
    Some(out)
}

/// Canonicalize the nearest existing ancestor and re-append the missing tail.
fn canonicalize_partial(p: &Path) -> Result<PathBuf, PathError> {
    let mut existing = p.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(&existing) {
            if meta.file_type().is_symlink() && !tail.is_empty() {
                // A dangling symlink in the middle: refuse rather than guess.
                if std::fs::canonicalize(&existing).is_err() {
                    return Err(PathError::Invalid);
                }
            }
            break;
        } else {
            let name = existing.file_name().ok_or(PathError::Invalid)?.to_owned();
            tail.push(name);
            if !existing.pop() {
                return Err(PathError::Invalid);
            }
        }
    }
    let mut base = std::fs::canonicalize(&existing).map_err(|_| PathError::Invalid)?;
    for n in tail.iter().rev() {
        base.push(n);
    }
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(dir: &Path) -> PathGuard {
        guard_roots(dir, &["ws"])
    }

    fn guard_roots(dir: &Path, names: &[&str]) -> PathGuard {
        guard_ws(dir, &[(names, true)])
    }

    /// Workspaces of (project names, writable); projects live in dir/<name>.
    fn guard_ws(dir: &Path, ws: &[(&[&str], bool)]) -> PathGuard {
        let mut roots = vec![];
        for (i, (names, _)) in ws.iter().enumerate() {
            for n in *names {
                roots.push(GuardRoot {
                    name: (*n).into(),
                    path: std::fs::canonicalize(dir.join(n)).unwrap(),
                    ws: i,
                });
            }
        }
        let wss = ws
            .iter()
            .enumerate()
            .map(|(i, (_, w))| (format!("w{i}"), *w))
            .collect();
        PathGuard::new(roots, wss, &DenyConfig::default(), vec![dir.join("data")]).unwrap()
    }

    fn setup() -> (tempfile::TempDir, PathGuard) {
        let t = tempfile::tempdir().unwrap();
        let ws = t.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(t.path().join("data")).unwrap();
        std::fs::write(ws.join("src/main.rs"), "fn main(){}").unwrap();
        std::fs::write(ws.join(".env"), "SECRET=1").unwrap();
        std::fs::write(t.path().join("outside.txt"), "nope").unwrap();
        let g = guard(t.path());
        (t, g)
    }

    #[test]
    fn relative_inside() {
        let (_t, g) = setup();
        let r = g.resolve("src/main.rs", Intent::Existing).unwrap();
        assert_eq!(r.rel, PathBuf::from("src/main.rs"));
    }

    #[test]
    fn dotdot_escape_blocked() {
        let (_t, g) = setup();
        assert!(matches!(
            g.resolve("../outside.txt", Intent::Existing),
            Err(PathError::Outside)
        ));
        assert!(matches!(
            g.resolve("src/../../outside.txt", Intent::Existing),
            Err(PathError::Outside)
        ));
        assert!(g.resolve("/etc/passwd", Intent::Existing).is_err());
    }

    #[test]
    fn symlink_escape_blocked() {
        let (t, g) = setup();
        let ws = t.path().join("ws");
        std::os::unix::fs::symlink(t.path().join("outside.txt"), ws.join("link")).unwrap();
        std::os::unix::fs::symlink(t.path(), ws.join("dirlink")).unwrap();
        assert!(matches!(
            g.resolve("link", Intent::Existing),
            Err(PathError::Outside)
        ));
        assert!(g.resolve("dirlink/outside.txt", Intent::Existing).is_err());
        assert!(g.resolve("dirlink/new.txt", Intent::Create).is_err());
    }

    #[test]
    fn symlink_to_denied_blocked() {
        let (t, g) = setup();
        let ws = t.path().join("ws");
        std::os::unix::fs::symlink(ws.join(".env"), ws.join("notes.txt")).unwrap();
        assert!(matches!(
            g.resolve("notes.txt", Intent::Existing),
            Err(PathError::Denied)
        ));
    }

    #[test]
    fn deny_list() {
        let (_t, g) = setup();
        assert!(matches!(
            g.resolve(".env", Intent::Existing),
            Err(PathError::Denied)
        ));
        assert!(matches!(
            g.resolve("a/b/.ENV", Intent::Create),
            Err(PathError::Denied)
        ));
        assert!(matches!(
            g.resolve(".git/config", Intent::Create),
            Err(PathError::Denied)
        ));
        assert!(matches!(
            g.resolve("keys/server.pem", Intent::Create),
            Err(PathError::Denied)
        ));
    }

    #[test]
    fn create_new_nested() {
        let (_t, g) = setup();
        let r = g.resolve("new/dir/file.txt", Intent::Create).unwrap();
        assert_eq!(r.rel, PathBuf::from("new/dir/file.txt"));
    }

    #[test]
    fn several_roots_are_equal() {
        let (t, _) = setup();
        let b = t.path().join("b");
        std::fs::create_dir_all(b.join("src")).unwrap();
        std::fs::create_dir_all(b.join("docs")).unwrap();
        std::fs::write(b.join("src/main.rs"), "").unwrap();
        std::fs::write(b.join("only.txt"), "").unwrap();
        let g = guard_roots(t.path(), &["ws", "b"]);
        let r = g.resolve("@ws/src/main.rs", Intent::Existing).unwrap();
        assert_eq!(r.display(&g), "@ws/src/main.rs");
        assert_eq!(g.display(1, Path::new("")), "@b");
        let r = g.resolve("only.txt", Intent::Existing).unwrap();
        assert_eq!(r.display(&g), "@b/only.txt");
        let r = g.resolve("docs/new.md", Intent::Create).unwrap();
        assert_eq!(r.display(&g), "@b/docs/new.md");
        for (p, i) in [
            ("src/main.rs", Intent::Existing),
            (".", Intent::Existing),
            ("new.txt", Intent::Create),
            ("src/new.rs", Intent::Create),
        ] {
            assert!(
                matches!(g.resolve(p, i), Err(PathError::PickRoot(_))),
                "{p}"
            );
        }
        assert!(matches!(
            g.resolve("nope.txt", Intent::Existing),
            Err(PathError::NotFound)
        ));
        assert!(matches!(
            g.resolve(".env", Intent::Existing),
            Err(PathError::Denied)
        ));
        assert!(g.resolve("../outside.txt", Intent::Existing).is_err());
    }

    #[test]
    fn read_only_workspaces_and_arg_paths_across_workspaces() {
        let (t, _) = setup();
        std::fs::create_dir_all(t.path().join("ro")).unwrap();
        let g = guard_ws(t.path(), &[(&["ws"], true), (&["ro"], false)]);
        let a = g.resolve("@ws/src/main.rs", Intent::Existing).unwrap();
        let b = g.resolve("@ro/x.txt", Intent::Create).unwrap();
        assert!(g.check_write(a.root).is_ok());
        assert!(matches!(g.check_write(b.root), Err(PathError::ReadOnly(_))));
        let cwd = g.resolve("@ws", Intent::Existing).unwrap();
        let ro = t.path().join("ro").canonicalize().unwrap();
        assert!(matches!(
            g.check_arg_path(&cwd, &ro.to_string_lossy()),
            Err(PathError::OtherWorkspace)
        ));
    }

    #[test]
    fn arg_paths() {
        let (_t, g) = setup();
        let cwd = g.resolve(".", Intent::Existing).unwrap();
        assert!(g.check_arg_path(&cwd, "src/main.rs").is_ok());
        assert!(g.check_arg_path(&cwd, "--manifest-path=/etc/x").is_err());
        assert!(g.check_arg_path(&cwd, "../outside.txt").is_err());
        assert!(g.check_arg_path(&cwd, "~/.ssh/id_rsa").is_err());
        assert!(g.check_arg_path(&cwd, "/etc/passwd").is_err());
        assert!(matches!(
            g.check_arg_path(&cwd, ".env"),
            Err(PathError::Denied)
        ));
        assert!(g.check_arg_path(&cwd, "status").is_ok());
    }
}
