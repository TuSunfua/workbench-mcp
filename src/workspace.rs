//! Workspaces, reloaded when the config file changes. See docs/architecture.md.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use crate::config::{effective_commands, Config, DenyConfig, Mode};
use crate::policy::command::CommandPolicy;
use crate::policy::path::PathGuard;

pub struct Project {
    pub name: String,
    /// Canonical path.
    pub path: PathBuf,
    pub description: Option<String>,
    /// Detected from marker files ("rust", "node/ts"…), empty when unknown.
    pub kind: String,
}

/// One workspace: what an agent session works in.
pub struct Workspace {
    pub name: String,
    pub description: Option<String>,
    pub mode: Mode,
    pub policy: CommandPolicy,
    pub projects: Vec<Project>,
    pub guard: PathGuard,
}

impl Workspace {
    pub fn writable(&self) -> bool {
        self.mode == Mode::ReadWrite
    }

    pub fn has_commands(&self) -> bool {
        self.policy.summary_programs(self.mode) != "none"
    }

    /// A few lines for agents: name, mode, description, projects, commands.
    /// One block per workspace for agents: the short form names projects and
    /// programs; the full form adds paths and allowed subcommands.
    pub fn describe(&self, full: bool) -> String {
        let mode = crate::admin::mode_str(self.mode);
        let mut s = format!("{} ({mode})", self.name);
        if let Some(d) = &self.description {
            let _ = write!(s, ": {d}");
        }
        s.push('\n');
        for p in &self.projects {
            let _ = write!(s, "  @{}", p.name);
            if full {
                let _ = write!(s, " = {}", p.path.display());
            }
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
                let _ = writeln!(s, "    {line}");
            }
        } else {
            let _ = writeln!(s, "  run: {}", self.policy.summary_programs(self.mode));
        }
        s
    }
}

type Snapshot = Arc<Vec<Arc<Workspace>>>;

pub struct Workspaces {
    snap: RwLock<Snapshot>,
    protected: Vec<PathBuf>,
    source: Option<Source>,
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
    pub fn new(cfg: &Config, config_path: Option<&Path>) -> anyhow::Result<Self> {
        let dd = &cfg.server.data_dir;
        let mut protected = vec![std::fs::canonicalize(dd).unwrap_or_else(|_| dd.clone())];
        if let Some(cp) = config_path {
            protected.push(std::fs::canonicalize(cp).unwrap_or_else(|_| cp.to_path_buf()));
        }
        let all = build(cfg, &protected)?;
        warn_about(&all, dd);
        Ok(Self {
            snap: RwLock::new(Arc::new(all)),
            protected,
            source: config_path.map(|p| Source {
                path: p.to_path_buf(),
                seen: Mutex::new(mtime(p)),
                checked: AtomicU64::new(0),
                fixed: fixed_part(cfg),
            }),
        })
    }

    pub fn all(&self) -> Snapshot {
        self.reload_if_changed();
        Arc::clone(&self.snap.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn get(&self, name: &str) -> Option<Arc<Workspace>> {
        self.all().iter().find(|w| w.name == name).cloned()
    }

    /// The configured workspaces among `grant`, in config order.
    pub fn granted(&self, grant: &[String]) -> Vec<Arc<Workspace>> {
        self.all()
            .iter()
            .filter(|w| grant.contains(&w.name))
            .cloned()
            .collect()
    }

    fn reload_if_changed(&self) {
        let Some(src) = &self.source else { return };
        let now = crate::util::now_secs();
        if src.checked.swap(now, Ordering::Relaxed) == now {
            return;
        }
        let m = mtime(&src.path);
        let mut seen = crate::util::lock(&src.seen);
        if m.is_none() || m == *seen {
            return;
        }
        *seen = m;
        let res = Config::load(&src.path).and_then(|cfg| {
            let all = build(&cfg, &self.protected)?;
            Ok((cfg, all))
        });
        match res {
            Ok((cfg, all)) => {
                warn_about(&all, &cfg.server.data_dir);
                let names: Vec<&str> = all.iter().map(|w| w.name.as_str()).collect();
                tracing::info!("config reloaded: workspaces {}", names.join(", "));
                if fixed_part(&cfg) != src.fixed {
                    tracing::warn!(
                        "only workspaces, commands and deny reload; restart to apply the other changes"
                    );
                }
                *self.snap.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(all);
            }
            Err(e) => tracing::warn!("config not reloaded, keeping the running one: {e:#}"),
        }
    }
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn build(cfg: &Config, protected: &[PathBuf]) -> anyhow::Result<Vec<Arc<Workspace>>> {
    cfg.workspaces
        .iter()
        .map(|w| {
            let mut projects: Vec<Project> = Vec::new();
            for p in w.projects() {
                let path = std::fs::canonicalize(&p.path).map_err(|e| {
                    anyhow::anyhow!(
                        "project '{}' ({}) in workspace '{}': {e}",
                        p.name,
                        p.path.display(),
                        w.name
                    )
                })?;
                if !path.is_dir() {
                    anyhow::bail!("project '{}' is not a directory", p.name);
                }
                if let Some(o) = projects
                    .iter()
                    .find(|o| o.path.starts_with(&path) || path.starts_with(&o.path))
                {
                    anyhow::bail!(
                        "workspace '{}': projects '{}' and '{}' overlap",
                        w.name,
                        o.name,
                        p.name
                    );
                }
                projects.push(Project {
                    kind: kind(&path),
                    name: p.name,
                    description: p.description,
                    path,
                });
            }
            let roots = projects
                .iter()
                .map(|p| (p.name.clone(), p.path.clone()))
                .collect();
            Ok(Arc::new(Workspace {
                name: w.name.clone(),
                description: w.description.clone(),
                mode: w.mode,
                policy: CommandPolicy::new(&effective_commands(&cfg.commands, w))?,
                guard: guard(&w.name, w.mode, roots, &cfg.deny, protected)?,
                projects,
            }))
        })
        .collect()
}

fn guard(
    name: &str,
    mode: Mode,
    roots: Vec<(String, PathBuf)>,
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

fn warn_about(all: &[Arc<Workspace>], dd: &Path) {
    let home = crate::config::home_dir();
    let dd = std::fs::canonicalize(dd).unwrap_or_else(|_| dd.to_path_buf());
    for p in all.iter().flat_map(|w| &w.projects) {
        if dd.starts_with(&p.path) {
            tracing::warn!(
                "data_dir is inside project '{}'; tools still cannot reach it, but keep it outside",
                p.name
            );
        }
        if p.path == home {
            tracing::warn!(
                "project '{}' is your whole home directory; consider a narrower one",
                p.name
            );
        }
    }
}

/// What a project is, from the files at its root.
fn kind(dir: &Path) -> String {
    const MARKERS: &[(&str, &str)] = &[
        ("Cargo.toml", "rust"),
        ("go.mod", "go"),
        ("pyproject.toml", "python"),
        ("requirements.txt", "python"),
        ("setup.py", "python"),
        ("pom.xml", "java"),
        ("build.gradle", "java"),
        ("build.gradle.kts", "kotlin"),
        ("Gemfile", "ruby"),
        ("composer.json", "php"),
        ("mix.exs", "elixir"),
        ("pubspec.yaml", "dart"),
        ("Package.swift", "swift"),
        ("CMakeLists.txt", "cmake"),
        ("Makefile", "make"),
        ("Dockerfile", "docker"),
        ("compose.yaml", "docker"),
        ("docker-compose.yml", "docker"),
    ];
    let has = |f: &str| dir.join(f).exists();
    let mut out: Vec<&str> = Vec::new();
    if has("package.json") {
        out.push(if has("tsconfig.json") {
            "node/ts"
        } else {
            "node"
        });
    }
    for (file, k) in MARKERS {
        if !out.contains(k) && has(file) {
            out.push(k);
        }
        if out.len() == 3 {
            break;
        }
    }
    out.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let w = Workspaces::new(&ok, None).unwrap();
        assert_eq!(w.granted(&["x".into(), "gone".into()]).len(), 1);
        assert_eq!(w.get("x").unwrap().projects[0].kind, "rust");
        assert!(w.get("x").unwrap().describe(false).contains("@a rust"));

        let bad = config(
            &format!(
                "[[workspace]]\nname = \"x\"\nprojects = [\"{}\", {{ name = \"b\", path = \"{}\" }}]\n",
                a.display(),
                a.join("b").display()
            ),
            t.path(),
        );
        let err = Workspaces::new(&bad, None).err().unwrap().to_string();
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
        let w = Workspaces::new(&Config::load(&path).unwrap(), Some(&path)).unwrap();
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
        bump(format!(
            "{head}[[workspace]]\nname = \"bad\"\nprojects = []\n"
        ));
        assert!(w.get("two").is_some());
    }
}
