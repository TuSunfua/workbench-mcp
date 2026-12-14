//! Workspaces, reloaded when the config file changes. See docs/architecture.md.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::config::{effective_commands, Config, DenyConfig, Mode};
use crate::policy::command::CommandPolicy;
use crate::policy::path::PathGuard;

pub struct Project {
    /// Canonical path.
    pub path: PathBuf,
    pub description: Option<String>,
    /// Languages and tools found in it, most files first ("rust,ts,docker"); empty when unknown.
    pub kind: String,
}

/// One workspace: what an agent session works in.
pub struct Workspace {
    pub name: String,
    /// Random, kept while the name stays; a workspace removed and added
    /// again, or renamed, gets a new one, so old grants do not carry over.
    pub id: String,
    pub description: Option<String>,
    pub mode: Mode,
    pub policy: CommandPolicy,
    pub projects: Vec<Project>,
    pub guard: PathGuard,
    /// Recent project changes, oldest first.
    pub changes: Vec<Change>,
    /// Number of the last change ever recorded.
    pub rev: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Removed,
    /// Relative paths start somewhere else: `path` is the new base, `was` the old.
    Base,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub n: u64,
    pub at: u64,
    pub kind: ChangeKind,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub was: Option<PathBuf>,
}

/// What the server last saw of one workspace's projects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct History {
    #[serde(default)]
    id: String,
    projects: Vec<PathBuf>,
    base: PathBuf,
    rev: u64,
    changes: Vec<Change>,
}

const MAX_CHANGES: usize = 20;

impl Workspace {
    /// What a connector's grant names: the workspace and its id.
    pub fn key(&self) -> String {
        format!("{}@{}", self.name, self.id)
    }

    pub fn writable(&self) -> bool {
        self.mode == Mode::ReadWrite
    }

    pub fn has_commands(&self) -> bool {
        self.policy.summary_programs(self.mode) != "none"
    }

    /// One block per workspace for agents: the base folder, each project as
    /// a path shown from it, and the programs; the full form adds each
    /// program's allowed subcommands.
    pub fn describe(&self, full: bool) -> String {
        let mode = crate::admin::mode_str(self.mode);
        let mut s = format!("{} ({mode})", self.name);
        if let Some(d) = &self.description {
            let _ = write!(s, ": {d}");
        }
        s.push('\n');
        if self.projects.is_empty() {
            s.push_str("  no projects yet\n");
        } else {
            let _ = writeln!(s, "  in {}", self.guard.base().display());
        }
        for (i, p) in self.projects.iter().enumerate() {
            if self.projects.len() == 1 && p.kind.is_empty() && p.description.is_none() {
                break;
            }
            let _ = write!(s, "  {}/", self.guard.display(i, Path::new("")));
            if !p.kind.is_empty() {
                let _ = write!(s, " {}", p.kind);
            }
            if let Some(d) = &p.description {
                let _ = write!(s, ": {d}");
            }
            s.push('\n');
        }
        if full {
            s.push_str("  run:\n");
            for line in self.policy.describe(self.mode).lines() {
                let _ = writeln!(s, "  {line}");
            }
        } else {
            let _ = writeln!(s, "  run: {}", self.policy.summary_programs(self.mode));
        }
        s
    }

    /// The changes `keep` selects, newest last, at most `max` lines; empty
    /// when there are none.
    pub fn changes_text(&self, keep: impl Fn(&Change) -> bool, max: usize) -> String {
        let list: Vec<&Change> = self.changes.iter().filter(|c| keep(c)).collect();
        let mut s = String::new();
        if list.len() > max {
            let _ = writeln!(s, "  …{} earlier", list.len() - max);
        }
        for c in &list[list.len().saturating_sub(max)..] {
            let t = crate::memory::fmt_time(c.at);
            let _ = match c.kind {
                ChangeKind::Added => {
                    writeln!(s, "  {t} added {}/", self.guard.display_abs(&c.path))
                }
                ChangeKind::Removed => writeln!(s, "  {t} removed {}", c.path.display()),
                ChangeKind::Base => writeln!(
                    s,
                    "  {t} relative paths now start at {} (was {})",
                    c.path.display(),
                    c.was.as_deref().unwrap_or(Path::new("?")).display()
                ),
            };
        }
        s
    }
}

type Snapshot = Arc<Vec<Arc<Workspace>>>;

pub struct Workspaces {
    snap: RwLock<Snapshot>,
    protected: Vec<PathBuf>,
    source: Option<Source>,
    history: Mutex<Histories>,
}

/// Project history of every workspace, kept in `file` when there is one.
struct Histories {
    file: Option<PathBuf>,
    map: BTreeMap<String, History>,
}

impl Histories {
    fn open(file: Option<&Path>) -> Self {
        Self {
            file: file.map(Path::to_path_buf),
            map: BTreeMap::new(),
        }
    }

    /// The file is read again each time, so `forget` from the CLI counts.
    fn load(&mut self) {
        if let Some(f) = &self.file {
            self.map = std::fs::read_to_string(f)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
        }
    }

    /// Compare each workspace with what was seen last, record the
    /// differences and hand each workspace its recent changes. A workspace
    /// seen for the first time starts with no changes.
    fn note(&mut self, all: &mut [Workspace]) {
        self.load();
        let now = crate::util::now_secs();
        let mut next = BTreeMap::new();
        for w in all.iter_mut() {
            let projects: Vec<PathBuf> = w.projects.iter().map(|p| p.path.clone()).collect();
            let base = w.guard.base().to_path_buf();
            let mut h = self.map.remove(&w.name).unwrap_or_else(|| History {
                projects: projects.clone(),
                base: base.clone(),
                ..Default::default()
            });
            h.id = if h.id.is_empty() {
                crate::util::new_id()
            } else {
                crate::util::upgrade_id(&h.id)
            };
            let push = |h: &mut History, kind, path: &Path, was: Option<PathBuf>| {
                h.rev += 1;
                h.changes.push(Change {
                    n: h.rev,
                    at: now,
                    kind,
                    path: path.to_path_buf(),
                    was,
                });
            };
            let gone: Vec<PathBuf> = h
                .projects
                .iter()
                .filter(|p| !projects.contains(p))
                .cloned()
                .collect();
            let new: Vec<PathBuf> = projects
                .iter()
                .filter(|p| !h.projects.contains(p))
                .cloned()
                .collect();
            for p in &gone {
                push(&mut h, ChangeKind::Removed, p, None);
            }
            for p in &new {
                push(&mut h, ChangeKind::Added, p, None);
            }
            if h.base != base && !h.projects.is_empty() && !projects.is_empty() {
                let was = Some(h.base.clone());
                push(&mut h, ChangeKind::Base, &base, was);
            }
            h.projects = projects;
            h.base = base;
            let n = h.changes.len();
            h.changes.drain(..n.saturating_sub(MAX_CHANGES));
            w.changes.clone_from(&h.changes);
            w.rev = h.rev;
            w.id.clone_from(&h.id);
            next.insert(w.name.clone(), h);
        }
        if next == self.map {
            return;
        }
        self.map = next;
        if let Some(f) = &self.file {
            match serde_json::to_vec(&self.map) {
                Ok(d) => {
                    if let Err(e) = crate::util::write_private_atomic(f, &d) {
                        tracing::warn!("saving project history failed: {e}");
                    }
                }
                Err(e) => tracing::warn!("encoding project history failed: {e}"),
            }
        }
    }
}

/// The config file a running server watches.
struct Source {
    path: PathBuf,
    /// Last mtime seen (loaded or refused).
    seen: Mutex<Option<SystemTime>>,
    /// Second of the last check; the file is looked at once a second at most.
    checked: AtomicU64,
    /// The sections a reload cannot change, to warn when they differ.
    fixed: String,
    /// Project folders of the running config and whether each was there,
    /// so a folder that appears or goes away is picked up without an edit.
    folders: Mutex<(Vec<PathBuf>, Vec<bool>)>,
}

fn folders(cfg: &Config) -> (Vec<PathBuf>, Vec<bool>) {
    let paths: Vec<PathBuf> = cfg
        .workspaces
        .iter()
        .flat_map(|w| w.projects().into_iter().map(|p| p.path))
        .collect();
    let there = present(&paths);
    (paths, there)
}

fn present(paths: &[PathBuf]) -> Vec<bool> {
    paths.iter().map(|p| p.is_dir()).collect()
}

/// Everything but workspaces, commands and deny, which a reload applies.
fn fixed_part(cfg: &Config) -> String {
    let mut v = serde_json::to_value(cfg).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        for k in ["workspace", "command", "deny", "limits"] {
            o.remove(k);
        }
    }
    v.to_string()
}

impl Workspaces {
    /// `history`: the file that keeps project changes across restarts.
    pub fn new(
        cfg: &Config,
        config_path: Option<&Path>,
        history: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let dd = &cfg.server.data_dir;
        let mut protected = vec![std::fs::canonicalize(dd).unwrap_or_else(|_| dd.clone())];
        if let Some(cp) = config_path {
            protected.push(std::fs::canonicalize(cp).unwrap_or_else(|_| cp.to_path_buf()));
        }
        let mut all = build(cfg, &protected)?;
        warn_about(&all, dd);
        let mut history = Histories::open(history);
        history.note(&mut all);
        Ok(Self {
            snap: RwLock::new(Arc::new(all.into_iter().map(Arc::new).collect())),
            history: Mutex::new(history),
            protected,
            source: config_path.map(|p| Source {
                path: p.to_path_buf(),
                seen: Mutex::new(crate::util::mtime(p)),
                checked: AtomicU64::new(0),
                fixed: fixed_part(cfg),
                folders: Mutex::new(folders(cfg)),
            }),
        })
    }

    pub fn all(&self) -> Snapshot {
        self.reload_if_changed();
        Arc::clone(
            &self
                .snap
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub fn get(&self, name: &str) -> Option<Arc<Workspace>> {
        self.all().iter().find(|w| w.name == name).cloned()
    }

    /// The configured workspaces among `grant` (keys), in config order.
    pub fn granted(&self, grant: &[String]) -> Vec<Arc<Workspace>> {
        self.all()
            .iter()
            .filter(|w| grant.contains(&w.key()))
            .cloned()
            .collect()
    }

    fn reload_if_changed(&self) {
        let Some(src) = &self.source else { return };
        let now = crate::util::now_secs();
        if src.checked.swap(now, Ordering::Relaxed) == now {
            return;
        }
        let m = crate::util::mtime(&src.path);
        let mut seen = crate::util::lock(&src.seen);
        let mut dirs = crate::util::lock(&src.folders);
        let now_there = present(&dirs.0);
        if m.is_none() || (m == *seen && now_there == dirs.1) {
            return;
        }
        *seen = m;
        dirs.1 = now_there;
        let res = Config::load(&src.path).and_then(|cfg| {
            let all = build(&cfg, &self.protected)?;
            Ok((cfg, all))
        });
        match res {
            Ok((cfg, mut all)) => {
                warn_about(&all, &cfg.server.data_dir);
                *dirs = folders(&cfg);
                crate::util::lock(&self.history).note(&mut all);
                let all: Vec<Arc<Workspace>> = all.into_iter().map(Arc::new).collect();
                let names: Vec<&str> = all.iter().map(|w| w.name.as_str()).collect();
                tracing::info!("config reloaded: workspaces {}", names.join(", "));
                if fixed_part(&cfg) != src.fixed {
                    tracing::warn!(
                        "only workspaces, commands and deny reload; restart to apply the other changes"
                    );
                }
                *self
                    .snap
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(all);
            }
            Err(e) => tracing::warn!("config not reloaded, keeping the running one: {e:#}"),
        }
    }
}

fn build(cfg: &Config, protected: &[PathBuf]) -> anyhow::Result<Vec<Workspace>> {
    cfg.workspaces
        .iter()
        .map(|w| {
            let mut projects: Vec<Project> = Vec::new();
            for p in w.projects() {
                // A missing folder (deleted, or a drive not mounted) leaves the
                // project out rather than stopping every workspace.
                let path = match std::fs::canonicalize(&p.path) {
                    Ok(path) if path.is_dir() => path,
                    Ok(_) => {
                        tracing::warn!("project {} is not a folder; left out", p.path.display());
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "project {} in workspace '{}' left out: {e}",
                            p.path.display(),
                            w.name
                        );
                        continue;
                    }
                };
                if let Some(o) = projects
                    .iter()
                    .find(|o| o.path.starts_with(&path) || path.starts_with(&o.path))
                {
                    anyhow::bail!(
                        "workspace '{}': projects {} and {} overlap",
                        w.name,
                        o.path.display(),
                        path.display()
                    );
                }
                projects.push(Project {
                    kind: kind(&path),
                    description: p.description,
                    path,
                });
            }
            let roots = projects.iter().map(|p| p.path.clone()).collect();
            Ok(Workspace {
                name: w.name.clone(),
                description: w.description.clone(),
                mode: w.mode,
                policy: CommandPolicy::new(&effective_commands(&cfg.commands, w))?,
                guard: guard(&w.name, w.mode, roots, &cfg.deny, protected)?,
                projects,
                changes: vec![],
                rev: 0,
                id: String::new(),
            })
        })
        .collect()
}

fn guard(
    name: &str,
    mode: Mode,
    roots: Vec<PathBuf>,
    deny: &DenyConfig,
    protected: &[PathBuf],
) -> anyhow::Result<PathGuard> {
    PathGuard::new(
        name,
        mode == Mode::ReadWrite,
        roots,
        deny,
        protected.to_vec(),
    )
}

fn warn_about(all: &[Workspace], dd: &Path) {
    let home = crate::config::home_dir();
    let dd = std::fs::canonicalize(dd).unwrap_or_else(|_| dd.to_path_buf());
    for p in all.iter().flat_map(|w| &w.projects) {
        if dd.starts_with(&p.path) {
            tracing::warn!(
                "data_dir is inside project {}; tools still cannot reach it, but keep it outside",
                p.path.display()
            );
        }
        if p.path == home {
            tracing::warn!(
                "project {} is your whole home directory; consider a narrower one",
                p.path.display()
            );
        }
    }
}

/// Drop a workspace from the project history file, for the CLI when it
/// removes or renames one: a workspace added later under that name is new.
pub fn forget(file: &Path, name: &str) -> anyhow::Result<()> {
    let Ok(text) = std::fs::read_to_string(file) else {
        return Ok(());
    };
    let mut map: BTreeMap<String, History> = serde_json::from_str(&text).unwrap_or_default();
    if map.remove(name).is_some() {
        crate::util::write_private_atomic(file, &serde_json::to_vec(&map)?)?;
    }
    Ok(())
}

/// The workspace name in a grant key.
pub fn grant_name(key: &str) -> &str {
    key.split_once('@').map_or(key, |(n, _)| n)
}

/// What a project is: its languages and tools, most files first. A bounded,
/// gitignore-aware walk that skips dependency, build and cache folders;
/// cached for a while so reloads stay cheap.
fn kind(dir: &Path) -> String {
    static CACHE: LazyLock<Mutex<HashMap<PathBuf, (u64, String)>>> =
        LazyLock::new(Default::default);
    let now = crate::util::now_secs();
    if let Some((at, k)) = crate::util::lock(&CACHE).get(dir) {
        if now < at + KIND_CACHE_SECS {
            return k.clone();
        }
    }
    let k = scan_kind(dir);
    let mut c = crate::util::lock(&CACHE);
    if c.len() > 1000 {
        c.clear();
    }
    c.insert(dir.to_path_buf(), (now, k.clone()));
    k
}

const KIND_CACHE_SECS: u64 = 600;
const KIND_MAX_DEPTH: usize = 5;
const KIND_MAX_ENTRIES: usize = 20_000;
const KIND_MAX_SHOWN: usize = 6;

/// Folders that hold other people's code or generated files, by name.
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "bower_components",
    "jspm_packages",
    "vendor",
    "third_party",
    "target",
    "dist",
    "build",
    "out",
    "bin",
    "obj",
    "coverage",
    "venv",
    "env",
    "site-packages",
    "__pycache__",
    "eggs",
    "wheels",
    "Pods",
    "Carthage",
    "DerivedData",
    "deps",
    "_build",
    "elm-stuff",
    "tmp",
    "temp",
    "cache",
    "logs",
];

/// A folder that marks itself as an environment or a cache.
fn generated(dir: &Path) -> bool {
    ["pyvenv.cfg", "CACHEDIR.TAG", ".package-lock.json"]
        .iter()
        .any(|f| dir.join(f).is_file())
}

fn scan_kind(dir: &Path) -> String {
    // (kind, is a language) -> files that count for it
    let mut counts: Vec<(&'static str, bool, usize)> = Vec::new();
    let mut add = |k: &'static str, lang: bool, n: usize| match counts.iter_mut().find(|c| c.0 == k)
    {
        Some(c) => c.2 += n,
        None => counts.push((k, lang, n)),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    let walker = ignore::WalkBuilder::new(dir)
        .max_depth(Some(KIND_MAX_DEPTH))
        .follow_links(false)
        .require_git(false)
        .filter_entry(|e| {
            !e.file_type().is_some_and(|t| t.is_dir())
                || e.depth() == 0
                || !(SKIP_DIRS.contains(&e.file_name().to_str().unwrap_or(""))
                    || generated(e.path()))
        })
        .build();
    for (i, e) in walker.flatten().enumerate() {
        if i >= KIND_MAX_ENTRIES || std::time::Instant::now() > deadline {
            break;
        }
        if !e.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let name = e.file_name().to_str().unwrap_or("");
        // Manifests weigh more than one source file.
        let marker = match name {
            "Cargo.toml" => Some("rust"),
            "go.mod" => Some("go"),
            "pyproject.toml" | "requirements.txt" | "setup.py" | "Pipfile" => Some("python"),
            "package.json" => Some("js"),
            "tsconfig.json" => Some("ts"),
            "pom.xml" | "build.gradle" => Some("java"),
            "build.gradle.kts" => Some("kotlin"),
            "Gemfile" => Some("ruby"),
            "composer.json" => Some("php"),
            "mix.exs" => Some("elixir"),
            "pubspec.yaml" => Some("dart"),
            "Package.swift" => Some("swift"),
            _ => None,
        };
        if let Some(k) = marker {
            add(k, true, 5);
            continue;
        }
        let tool = match name {
            "Dockerfile"
            | "compose.yaml"
            | "compose.yml"
            | "docker-compose.yml"
            | "docker-compose.yaml" => Some("docker"),
            "Makefile" | "makefile" | "GNUmakefile" => Some("make"),
            "CMakeLists.txt" => Some("cmake"),
            _ if name.starts_with("Dockerfile.") || name.ends_with(".Dockerfile") => Some("docker"),
            _ => None,
        };
        if let Some(k) = tool {
            add(k, false, 1);
            continue;
        }
        let ext = name.rsplit_once('.').map_or("", |(_, x)| x);
        let lang = match ext {
            "rs" => "rust",
            "py" => "python",
            "ts" | "tsx" | "mts" | "cts" => "ts",
            "js" | "jsx" | "mjs" | "cjs" | "vue" | "svelte" => "js",
            "go" => "go",
            "java" => "java",
            "kt" | "kts" => "kotlin",
            "rb" => "ruby",
            "php" => "php",
            "swift" => "swift",
            "dart" => "dart",
            "ex" | "exs" => "elixir",
            "c" | "h" => "c",
            "cc" | "cpp" | "cxx" | "hpp" | "hh" => "c++",
            "cs" => "c#",
            "scala" => "scala",
            "lua" => "lua",
            "sh" | "bash" => "shell",
            _ => continue,
        };
        add(lang, true, 1);
    }
    // TypeScript projects carry package.json too: count it once, as ts.
    if let (Some(ts), Some(js)) = (
        counts.iter().position(|c| c.0 == "ts"),
        counts.iter().position(|c| c.0 == "js"),
    ) {
        if counts[ts].2 >= counts[js].2.saturating_sub(5) {
            let n = counts[js].2;
            counts[ts].2 += n.min(5);
            counts[js].2 = n.saturating_sub(5);
        }
    }
    // A language shows when it has a manifest or a few files; shell scripts
    // only when nothing else is there.
    let has_main = counts.iter().any(|c| c.1 && c.0 != "shell" && c.2 >= 3);
    counts.retain(|c| !c.1 || (c.2 >= 3 && !(c.0 == "shell" && has_main)));
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(b.0)));
    counts
        .iter()
        .take(KIND_MAX_SHOWN)
        .map(|c| c.0)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_looks_deeper_and_skips_dependencies() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let w = |p: &str| {
            let p = d.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "x").unwrap();
        };
        for f in [
            "Makefile",
            "deploy/Dockerfile",
            "services/api/pyproject.toml",
            "services/api/app/main.py",
            "services/api/app/db.py",
            "tools/agent/Cargo.toml",
            "tools/agent/src/main.rs",
            "web/package.json",
            "web/tsconfig.json",
            "web/src/a.ts",
            "web/src/b.tsx",
        ] {
            w(f);
        }
        for i in 0..50 {
            w(&format!("web/node_modules/dep/f{i}.js"));
            w(&format!("tools/agent/target/debug/f{i}.rs"));
            w(&format!("myenv/lib/f{i}.go"));
            w(&format!(".git/objects/f{i}.c"));
        }
        w("myenv/pyvenv.cfg");
        let k = scan_kind(d);
        assert_eq!(k, "ts,python,rust,docker,make", "{k}");
    }

    fn config(toml_ws: &str, data: &Path) -> Config {
        let mut c: Config = toml::from_str(&format!(
            "[server]\npublic_url = \"https://w.example.com\"\ndata_dir = \"{}\"\n{toml_ws}",
            data.display()
        ))
        .unwrap();
        c.finish().unwrap();
        c
    }

    #[test]
    fn overlap_only_matters_inside_a_workspace() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir_all(a.join("b")).unwrap();
        std::fs::write(a.join("Cargo.toml"), "").unwrap();
        let ok = config(
            &format!(
                "[[workspace]]\nname = \"x\"\nprojects = [\"{}\"]\n\
                 [[workspace]]\nname = \"y\"\nprojects = [\"{}\"]\n",
                a.display(),
                a.join("b").display()
            ),
            t.path(),
        );
        let w = Workspaces::new(&ok, None, None).unwrap();
        let x = w.get("x").unwrap().key();
        assert_eq!(w.granted(&[x, "x".into(), "gone".into()]).len(), 1);
        assert_eq!(w.get("x").unwrap().projects[0].kind, "rust");
        assert!(w.get("x").unwrap().describe(false).contains("  ./ rust\n"));

        let bad = config(
            &format!(
                "[[workspace]]\nname = \"x\"\nprojects = [\"{}\", {{ path = \"{}\" }}]\n",
                a.display(),
                a.join("b").display()
            ),
            t.path(),
        );
        let err = Workspaces::new(&bad, None, None).err().unwrap().to_string();
        assert!(err.contains("overlap"), "{err}");
    }

    #[test]
    fn reloads_when_the_file_changes_and_keeps_the_old_on_error() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("p")).unwrap();
        let head = format!(
            "[server]\npublic_url = \"https://w.example.com\"\ndata_dir = \"{}\"\n",
            t.path().join("d").display()
        );
        let ws = |n: &str| {
            format!(
                "[[workspace]]\nname = \"{n}\"\nprojects = [\"{}\"]\n",
                t.path().join("p").display()
            )
        };
        let path = t.path().join("c.toml");
        std::fs::write(&path, format!("{head}{}", ws("one"))).unwrap();
        let w = Workspaces::new(&Config::load(&path).unwrap(), Some(&path), None).unwrap();
        assert!(w.get("one").is_some());

        let bump = |text: String| {
            std::fs::write(&path, text).unwrap();
            let f = std::fs::File::options().write(true).open(&path).unwrap();
            let later = SystemTime::now() + std::time::Duration::from_secs(5);
            f.set_modified(later).unwrap();
            w.source
                .as_ref()
                .unwrap()
                .checked
                .store(0, Ordering::Relaxed);
        };
        bump(format!("{head}{}{}", ws("one"), ws("two")));
        assert!(w.get("two").is_some());
        bump(format!("{head}[[workspace]]\nname = \"bad name\"\n"));
        assert!(w.get("two").is_some());
    }

    #[test]
    fn project_history_and_ids() {
        let t = tempfile::tempdir().unwrap();
        for d in ["a", "b"] {
            std::fs::create_dir_all(t.path().join(d)).unwrap();
        }
        let file = t.path().join("projects.json");
        let ws = |ps: &[&str]| {
            let list: Vec<String> = ps
                .iter()
                .map(|p| format!("\"{}\"", t.path().join(p).display()))
                .collect();
            config(
                &format!(
                    "[[workspace]]\nname = \"x\"\nprojects = [{}]\n",
                    list.join(", ")
                ),
                t.path(),
            )
        };
        let first = Workspaces::new(&ws(&["a"]), None, Some(&file)).unwrap();
        let x = first.get("x").unwrap();
        assert!(x.changes.is_empty() && x.rev == 0);
        let id = x.id.clone();
        assert!(crate::util::is_id(&id), "{id}");
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replace(&id, "Ab-9_xYz")).unwrap();
        let old = Workspaces::new(&ws(&["a"]), None, Some(&file)).unwrap();
        let id = crate::util::upgrade_id("Ab-9_xYz");
        assert_eq!(old.get("x").unwrap().id, id, "old ids are upgraded");

        let second = Workspaces::new(&ws(&["a", "b"]), None, Some(&file)).unwrap();
        let x = second.get("x").unwrap();
        assert_eq!(x.id, id, "same name, same id across restarts");
        let kinds: Vec<ChangeKind> = x.changes.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, [ChangeKind::Added, ChangeKind::Base]);
        let text = x.changes_text(|_| true, 5);
        assert!(
            text.contains(" added b/\n") && text.contains("(was "),
            "{text}"
        );
        assert!(x.changes_text(|c| c.n > 1, 5).lines().count() == 1);

        let third = Workspaces::new(&ws(&["b"]), None, Some(&file)).unwrap();
        let x = third.get("x").unwrap();
        assert_eq!(x.rev, 4);
        assert!(x.changes_text(|c| c.n > 2, 5).contains(" removed "));

        forget(&file, "x").unwrap();
        let fourth = Workspaces::new(&ws(&["b"]), None, Some(&file)).unwrap();
        let x = fourth.get("x").unwrap();
        assert!(
            x.id != id && x.changes.is_empty(),
            "forgotten: a new workspace"
        );
    }
}
