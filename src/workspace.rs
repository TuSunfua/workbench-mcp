//! Workspaces and the per-connector view built from its grant. See docs/architecture.md.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::config::{effective_commands, Config, DenyConfig, Mode};
use crate::policy::command::CommandPolicy;
use crate::policy::path::{GuardRoot, PathGuard};

pub struct Workspace {
    pub name: String,
    pub mode: Mode,
    pub policy: CommandPolicy,
    /// (name, canonical path)
    pub projects: Vec<(String, PathBuf)>,
}

/// What one connector sees: the workspaces it was granted and their projects.
pub struct View {
    pub guard: PathGuard,
    pub workspaces: Vec<Arc<Workspace>>,
}

impl View {
    /// The workspace a resolved path's root belongs to.
    pub fn workspace(&self, root: usize) -> &Workspace {
        &self.workspaces[self.guard.workspace_of(root)]
    }

    pub fn any_writable(&self) -> bool {
        self.workspaces.iter().any(|w| w.mode == Mode::ReadWrite)
    }

    pub fn any_commands(&self) -> bool {
        self.workspaces
            .iter()
            .any(|w| w.policy.summary_programs(w.mode) != "none")
    }
}

pub struct Workspaces {
    all: Vec<Arc<Workspace>>,
    deny: DenyConfig,
    protected: Vec<PathBuf>,
    views: Mutex<HashMap<Vec<String>, Arc<View>>>,
}

impl Workspaces {
    pub fn new(cfg: &Config, config_path: Option<&Path>) -> anyhow::Result<Self> {
        let mut all = Vec::new();
        for w in &cfg.workspaces {
            let mut projects = Vec::new();
            for p in w.projects() {
                let canon = std::fs::canonicalize(&p.path).map_err(|e| {
                    anyhow::anyhow!(
                        "project '{}' ({}) in workspace '{}': {e}",
                        p.name,
                        p.path.display(),
                        w.name
                    )
                })?;
                if !canon.is_dir() {
                    anyhow::bail!("project '{}' is not a directory", p.name);
                }
                projects.push((p.name, canon));
            }
            all.push(Arc::new(Workspace {
                name: w.name.clone(),
                mode: w.mode(cfg.server.mode),
                policy: CommandPolicy::new(&effective_commands(&cfg.commands, w))?,
                projects,
            }));
        }
        let flat: Vec<&(String, PathBuf)> = all.iter().flat_map(|w| &w.projects).collect();
        for (i, a) in flat.iter().enumerate() {
            for b in &flat[i + 1..] {
                if a.1.starts_with(&b.1) || b.1.starts_with(&a.1) {
                    anyhow::bail!(
                        "projects '{}' and '{}' overlap; a folder belongs to one project",
                        a.0,
                        b.0
                    );
                }
            }
        }
        let dd = &cfg.server.data_dir;
        let mut protected = vec![std::fs::canonicalize(dd).unwrap_or_else(|_| dd.clone())];
        if let Some(cp) = config_path {
            protected.push(std::fs::canonicalize(cp).unwrap_or_else(|_| cp.to_path_buf()));
        }
        let me = Self {
            all,
            deny: cfg.deny.clone(),
            protected,
            views: Mutex::default(),
        };
        // Fail at startup, not at a connector's first call, on a bad deny glob.
        me.build(me.all.clone())?;
        Ok(me)
    }

    pub fn all(&self) -> &[Arc<Workspace>] {
        &self.all
    }

    /// The view for a grant (workspace names). Names no longer configured are
    /// ignored; `None` when nothing granted is left.
    pub fn view(&self, grant: &[String]) -> Option<Arc<View>> {
        let picked: Vec<Arc<Workspace>> = self
            .all
            .iter()
            .filter(|w| grant.contains(&w.name))
            .cloned()
            .collect();
        if picked.is_empty() {
            return None;
        }
        let key: Vec<String> = picked.iter().map(|w| w.name.clone()).collect();
        let mut views = crate::util::lock(&self.views);
        if let Some(v) = views.get(&key) {
            return Some(Arc::clone(v));
        }
        let v = Arc::new(self.build(picked).ok()?);
        views.insert(key, Arc::clone(&v));
        Some(v)
    }

    fn build(&self, workspaces: Vec<Arc<Workspace>>) -> anyhow::Result<View> {
        let roots = workspaces
            .iter()
            .enumerate()
            .flat_map(|(i, w)| {
                w.projects.iter().map(move |(n, p)| GuardRoot {
                    name: n.clone(),
                    path: p.clone(),
                    ws: i,
                })
            })
            .collect();
        let ws = workspaces
            .iter()
            .map(|w| (w.name.clone(), w.mode == Mode::ReadWrite))
            .collect();
        Ok(View {
            guard: PathGuard::new(roots, ws, &self.deny, self.protected.clone())?,
            workspaces,
        })
    }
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
    fn overlapping_projects_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir_all(a.join("b")).unwrap();
        let ok = config(
            &format!(
                "[[workspace]]\nname = \"x\"\nprojects = [\"{}\"]\n",
                a.display()
            ),
            t.path(),
        );
        let w = Workspaces::new(&ok, None).unwrap();
        assert!(w.view(&["x".into()]).is_some());
        assert!(w.view(&["gone".into()]).is_none());

        let bad = config(
            &format!(
                "[[workspace]]\nname = \"x\"\nprojects = [\"{}\"]\n\
                 [[workspace]]\nname = \"y\"\nmode = \"read_only\"\nprojects = [\"{}\"]\n",
                a.display(),
                a.join("b").display()
            ),
            t.path(),
        );
        let err = Workspaces::new(&bad, None).err().unwrap().to_string();
        assert!(err.contains("overlap"), "{err}");
    }
}
