//! Confines every path to the configured workspace roots.
//!
//! Rules:
//! * Relative paths resolve against the first root; `@name/...` picks a root by name;
//!   absolute paths must already be inside a root.
//! * `..` is resolved lexically, then the result is canonicalized (symlinks resolved)
//!   and must still be inside a root. For paths that do not exist yet, the nearest
//!   existing ancestor is canonicalized.
//! * The deny globs are checked against both the requested and the resolved path,
//!   so a symlink cannot be used to reach `.env` under another name.
//! * The server's own data dir and config file are always off limits.

use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::config::Config;

#[derive(Debug)]
pub struct PathGuard {
    roots: Vec<(String, PathBuf)>,
    deny: GlobSet,
    protected: Vec<PathBuf>,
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
    #[error("path is outside the workspace roots")]
    Outside,
    #[error("path is blocked by the deny list")]
    Denied,
    #[error("no such file or directory")]
    NotFound,
    #[error("unknown workspace root '@{0}'")]
    UnknownRoot(String),
    #[error("invalid path")]
    Invalid,
}

impl PathGuard {
    pub fn new(cfg: &Config, config_path: Option<&Path>) -> anyhow::Result<Self> {
        let mut roots = Vec::new();
        for r in &cfg.workspace {
            let canon = std::fs::canonicalize(&r.path).map_err(|e| {
                anyhow::anyhow!("workspace '{}' ({}): {e}", r.name, r.path.display())
            })?;
            if !canon.is_dir() {
                anyhow::bail!("workspace '{}' is not a directory", r.name);
            }
            roots.push((r.name.clone(), canon));
        }
        let mut b = GlobSetBuilder::new();
        for p in cfg.deny.patterns.iter().chain(cfg.deny.extra.iter()) {
            let g = GlobBuilder::new(p)
                .literal_separator(true)
                .case_insensitive(true)
                .build()
                .map_err(|e| anyhow::anyhow!("bad deny pattern {p}: {e}"))?;
            b.add(g);
        }
        let deny = b.build()?;
        let mut protected = Vec::new();
        let dd = &cfg.server.data_dir;
        protected.push(std::fs::canonicalize(dd).unwrap_or_else(|_| dd.clone()));
        if let Some(cp) = config_path {
            protected.push(std::fs::canonicalize(cp).unwrap_or_else(|_| cp.to_path_buf()));
        }
        Ok(Self {
            roots,
            deny,
            protected,
        })
    }

    pub fn roots(&self) -> &[(String, PathBuf)] {
        &self.roots
    }

    pub fn display(&self, root: usize, rel: &Path) -> String {
        let r = rel.to_string_lossy();
        let r = if r.is_empty() { "." } else { &r };
        if root == 0 {
            r.to_string()
        } else {
            format!("@{}/{}", self.roots[root].0, r)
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
        } else {
            self.roots[0].1.join(input)
        };
        let lexical = normalize(&candidate).ok_or(PathError::Outside)?;

        // Requested path must already look like it is inside a root.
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
    /// `~`, or containing `..`. They must resolve inside a root and not be denied.
    pub fn check_arg_path(&self, cwd: &Path, arg: &str) -> Result<(), PathError> {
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
            cwd.join(value)
        };
        let lexical = normalize(&p).ok_or(PathError::Outside)?;
        match self.locate(&lexical) {
            Some((_, rel)) => {
                if self.is_denied_rel(&rel) || self.is_protected(&lexical) {
                    return Err(PathError::Denied);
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
    use crate::config::*;

    fn guard(dir: &Path) -> PathGuard {
        let cfg = Config {
            server: ServerConfig {
                bind: "127.0.0.1:1".parse().unwrap(),
                public_url: "https://x.example".into(),
                data_dir: dir.join("data"),
                mode: Mode::ReadOnly,
                allow_non_loopback: false,
                allowed_origins: vec![],
            },
            limits: Limits::default(),
            workspace: vec![Root {
                name: "ws".into(),
                path: dir.join("ws"),
            }],
            deny: DenyConfig::default(),
            commands: vec![],
            oauth: OAuthConfig::default(),
            context: Default::default(),
            memory: Default::default(),
        };
        PathGuard::new(&cfg, None).unwrap()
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
    fn arg_paths() {
        let (t, g) = setup();
        let cwd = t.path().join("ws");
        let cwd = std::fs::canonicalize(cwd).unwrap();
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
