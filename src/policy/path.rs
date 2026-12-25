//! Confines every path to the projects of one workspace. See docs/architecture.md.

use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use unicode_normalization::UnicodeNormalization;

use crate::config::DenyConfig;

/// The projects of one workspace, as file tools may see them.
#[derive(Debug)]
pub struct PathGuard {
    /// Canonical project paths.
    roots: Vec<PathBuf>,
    /// Deepest folder holding every project; relative paths start here.
    base: PathBuf,
    workspace: String,
    writable: bool,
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
    #[error("path is outside your projects")]
    Outside,
    #[error("path is blocked by the deny list")]
    Denied,
    #[error("no such file or directory")]
    NotFound,
    #[error("invalid path")]
    Invalid,
    #[error("path is outside your projects; start it with one of {0}")]
    PickProject(String),
    #[error("workspace '{0}' is read-only")]
    ReadOnly(String),
}

impl PathGuard {
    pub fn new(
        workspace: &str,
        writable: bool,
        roots: Vec<PathBuf>,
        deny: &DenyConfig,
        protected: Vec<PathBuf>,
    ) -> anyhow::Result<Self> {
        let mut b = GlobSetBuilder::new();
        for p in deny.patterns.iter().chain(deny.extra.iter()) {
            // ASCII case is globset's job; folding could break a class like `[Z-a]`.
            let folded = if p.is_ascii() { p.clone() } else { fold(p) };
            let g = GlobBuilder::new(&folded)
                .literal_separator(true)
                .case_insensitive(true)
                .build()
                .map_err(|e| anyhow::anyhow!("bad deny pattern {p}: {e}"))?;
            b.add(g);
        }
        Ok(Self {
            base: common_base(&roots),
            roots,
            workspace: workspace.to_string(),
            writable,
            deny: b.build()?,
            protected,
        })
    }

    /// Refuse writes in a read-only workspace.
    pub fn check_write(&self) -> Result<(), PathError> {
        if self.writable {
            Ok(())
        } else {
            Err(PathError::ReadOnly(self.workspace.clone()))
        }
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    pub fn display(&self, root: usize, rel: &Path) -> String {
        self.show(&self.roots[root].join(rel))
    }

    /// How a path is shown: relative to the base ("." for the base itself),
    /// or absolute when the base is "/", so it can always be passed back.
    fn show(&self, abs: &Path) -> String {
        if self.base == Path::new("/") {
            return abs.display().to_string();
        }
        match abs.strip_prefix(&self.base) {
            Ok(r) if r.as_os_str().is_empty() => ".".into(),
            Ok(r) => r.to_string_lossy().into_owned(),
            Err(_) => abs.display().to_string(),
        }
    }

    /// `api/, web/`: every project as shown, for messages.
    fn project_list(&self) -> String {
        let names: Vec<String> = self
            .roots
            .iter()
            .map(|r| format!("{}/", self.show(r)))
            .collect();
        names.join(", ")
    }

    pub fn resolve(&self, input: &str, intent: Intent) -> Result<Resolved, PathError> {
        if input.contains('\0') {
            return Err(PathError::Invalid);
        }
        let input = if input.trim().is_empty() { "." } else { input };
        let relative = !Path::new(input).is_absolute();
        let outside = || {
            if relative && self.roots.len() > 1 {
                PathError::PickProject(self.project_list())
            } else {
                PathError::Outside
            }
        };
        let lexical = normalize(&self.base.join(input)).ok_or_else(outside)?;

        let (_, req_rel) = self.locate(&lexical).ok_or_else(outside)?;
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
        for (i, r) in self.roots.iter().enumerate() {
            if p.starts_with(r) {
                let len = r.as_os_str().len();
                if best.is_none_or(|(_, l)| len > l) {
                    best = Some((i, len));
                }
            }
        }
        best.map(|(i, _)| (i, p.strip_prefix(&self.roots[i]).unwrap().to_path_buf()))
    }

    pub fn is_denied_rel(&self, rel: &Path) -> bool {
        if rel.as_os_str().is_empty() {
            return false;
        }
        match rel.to_str() {
            Some(s) if s.is_ascii() => self.deny.is_match(rel),
            _ => self.deny.is_match(fold(&rel.to_string_lossy())),
        }
    }

    pub fn is_protected(&self, abs: &Path) -> bool {
        self.protected.iter().any(|p| starts_with_folded(abs, p))
    }

    /// For walkers: is this absolute (non-symlink-followed) path allowed?
    pub fn allowed_abs(&self, abs: &Path) -> bool {
        match self.locate(abs) {
            Some((_, rel)) => !self.is_denied_rel(&rel) && !self.is_protected(abs),
            None => false,
        }
    }

    /// Where `input` points, without touching the disk: relative input
    /// starts at the base. `None` if it climbs above `/`.
    pub fn absolute(&self, input: &str) -> Option<PathBuf> {
        normalize(&self.base.join(input.trim()))
    }

    /// Relative display path for an absolute path inside a root.
    pub fn display_abs(&self, abs: &Path) -> String {
        match self.locate(abs) {
            Some((i, rel)) => self.display(i, &rel),
            None => abs.display().to_string(),
        }
    }

    /// Heuristic check for command arguments that look like paths: absolute,
    /// `~`, or containing `..`. They must resolve inside a project and not be denied.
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

/// The deepest folder that holds every root ("/" when there is none).
fn common_base(roots: &[PathBuf]) -> PathBuf {
    let Some(first) = roots.first() else {
        return PathBuf::from("/");
    };
    let mut base = first.clone();
    while !roots.iter().all(|r| r.starts_with(&base)) {
        if !base.pop() {
            return PathBuf::from("/");
        }
    }
    base
}

/// One spelling for every name a case-insensitive filesystem (macOS) takes for
/// the same file: case, Unicode composition, and characters HFS+ ignores.
fn fold(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    s.nfd()
        .filter(|c| {
            !matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{206a}'..='\u{206f}' | '\u{feff}')
        })
        // Upper then lower also folds `ſ` to `s` and `ﬁ` to `fi`.
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .nfc()
        .collect()
}

/// `Path::starts_with`, comparing folded names.
fn starts_with_folded(p: &Path, prefix: &Path) -> bool {
    let mut names = p.components();
    prefix.components().all(|want| {
        names.next().is_some_and(|got| {
            let (got, want) = (got.as_os_str(), want.as_os_str());
            got == want || fold(&got.to_string_lossy()) == fold(&want.to_string_lossy())
        })
    })
}

/// Lexically resolve `.` and `..` in an absolute path. `None` if it climbs
/// above `/` or names a macOS fork (`file/..namedfork/data` is `file` itself).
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
            Component::Normal(n) if n.eq_ignore_ascii_case("..namedfork") => return None,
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
        guard_ws(dir, names, true)
    }

    /// One workspace whose projects live in dir/<name>.
    fn guard_ws(dir: &Path, names: &[&str], writable: bool) -> PathGuard {
        let roots = names
            .iter()
            .map(|n| std::fs::canonicalize(dir.join(n)).unwrap())
            .collect();
        let deny = DenyConfig::default();
        PathGuard::new("w", writable, roots, &deny, vec![dir.join("data")]).unwrap()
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

    /// Other spellings a case-insensitive filesystem opens as the same file.
    #[test]
    fn deny_list_sees_through_spellings() {
        let (t, _) = setup();
        let roots = vec![std::fs::canonicalize(t.path().join("ws")).unwrap()];
        let deny = DenyConfig {
            extra: vec!["**/B\u{1ea3}o m\u{1ead}t/**".into()],
            ..DenyConfig::default()
        };
        let g = PathGuard::new("w", true, roots, &deny, vec![]).unwrap();
        let cwd = g.resolve(".", Intent::Existing).unwrap();
        for p in [
            ".\u{17f}sh/config",
            ".\u{212a}ube/config",
            ".g\u{200c}it/config",
            "a.tf\u{fb06}ate",
            "B\u{1ea3}o m\u{1ead}t/x",
            "Ba\u{309}o ma\u{323}\u{302}t/x",
            "B\u{1ea2}O M\u{1eac}T/x",
        ] {
            let r = g.resolve(p, Intent::Create);
            assert!(matches!(r, Err(PathError::Denied)), "{p}: {r:?}");
            let r = g.check_arg_path(&cwd, p);
            assert!(matches!(r, Err(PathError::Denied)), "{p}: {r:?}");
        }
        let r = g.resolve_entry(".\u{17f}sh/x", Intent::Create);
        assert!(matches!(r, Err(PathError::Denied)), "{r:?}");
        assert!(g.resolve("B\u{1ea3}o c\u{e1}o.md", Intent::Create).is_ok());
    }

    #[test]
    fn protected_paths_ignore_case() {
        let (t, _) = setup();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let deny = DenyConfig::default();
        let protected = vec![root.join("data"), root.join("config.toml")];
        let g = PathGuard::new("w", true, vec![root], &deny, protected).unwrap();
        let cwd = g.resolve(".", Intent::Existing).unwrap();
        for p in ["data", "DATA/state.json", "Config.toml"] {
            let r = g.resolve_entry(p, Intent::Create);
            assert!(matches!(r, Err(PathError::Denied)), "{p}: {r:?}");
            assert!(g.check_arg_path(&cwd, p).is_err(), "{p}");
        }
        assert!(g.resolve("database/x", Intent::Create).is_ok());
    }

    #[test]
    fn named_forks_refused() {
        let (_t, g) = setup();
        let cwd = g.resolve(".", Intent::Existing).unwrap();
        for p in [".env/..namedfork/data", "src/main.rs/..NamedFork/rsrc"] {
            assert!(g.resolve(p, Intent::Existing).is_err(), "{p}");
            assert!(g.resolve(p, Intent::Create).is_err(), "{p}");
            assert!(g.resolve_entry(p, Intent::Create).is_err(), "{p}");
            assert!(g.check_arg_path(&cwd, p).is_err(), "{p}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn existing_files_under_another_case() {
        let (_t, g) = setup();
        let r = g.resolve("SRC/Main.rs", Intent::Existing).unwrap();
        assert_eq!(r.rel, PathBuf::from("src/main.rs"));
        assert!(matches!(
            g.resolve(".ENV", Intent::Existing),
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
    fn several_projects_share_a_base() {
        let (t, _) = setup();
        let b = t.path().join("b");
        std::fs::create_dir_all(b.join("src")).unwrap();
        std::fs::write(b.join("src/main.rs"), "").unwrap();
        let g = guard_roots(t.path(), &["ws", "b"]);
        assert_eq!(g.base(), std::fs::canonicalize(t.path()).unwrap());
        let r = g.resolve("ws/src/main.rs", Intent::Existing).unwrap();
        assert_eq!(r.display(&g), "ws/src/main.rs");
        assert_eq!(g.display(1, Path::new("")), "b");
        let abs = g.base().join("b/src/main.rs");
        let r = g.resolve(&abs.to_string_lossy(), Intent::Existing).unwrap();
        assert_eq!(r.display(&g), "b/src/main.rs");
        let r = g.resolve("b/docs/new.md", Intent::Create).unwrap();
        assert_eq!(r.display(&g), "b/docs/new.md");
        for p in ["src/main.rs", ".", "outside.txt", "data/x"] {
            assert!(
                matches!(g.resolve(p, Intent::Create), Err(PathError::PickProject(_))),
                "{p}"
            );
        }
        assert!(matches!(
            g.resolve("b/nope.txt", Intent::Existing),
            Err(PathError::NotFound)
        ));
        assert!(matches!(
            g.resolve("ws/.env", Intent::Existing),
            Err(PathError::Denied)
        ));
        assert!(g.resolve("../outside.txt", Intent::Existing).is_err());
    }

    #[test]
    fn base_of_unrelated_projects_is_root() {
        let roots = [PathBuf::from("/a/x"), PathBuf::from("/b/y")];
        assert_eq!(common_base(&roots), PathBuf::from("/"));
        let roots = [PathBuf::from("/c/a"), PathBuf::from("/c/ab")];
        assert_eq!(common_base(&roots), PathBuf::from("/c"));
    }

    #[test]
    fn read_only_workspace_refuses_writes() {
        let (t, _) = setup();
        let g = guard_ws(t.path(), &["ws"], false);
        assert!(g.resolve("x.txt", Intent::Create).is_ok());
        assert!(matches!(g.check_write(), Err(PathError::ReadOnly(_))));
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
