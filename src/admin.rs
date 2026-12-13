//! Edits config.toml in place, keeping comments, for the workspace, project and command CLI.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use toml_edit::{value, Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value};

use crate::config::{
    check_name, effective_commands, expand, standard_commands, CommandRule, Config, Mode,
};

pub struct ConfigDoc {
    path: PathBuf,
    doc: DocumentMut,
}

/// What `remove_command` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Removed {
    /// The layer's own rules were deleted; nothing inherited is left.
    Rules,
    /// Inherited rules remain, so the program was added to `exclude_commands`.
    Excluded,
    /// Own rules deleted and the inherited ones excluded.
    RulesAndExcluded,
}

impl ConfigDoc {
    pub fn open(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let doc = text
            .parse::<DocumentMut>()
            .with_context(|| format!("parsing {}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            doc,
        })
    }

    /// A new config with only `[server]`.
    pub fn create(path: &Path, public_url: &str, data_dir: &Path) -> Self {
        let text = format!(
            "# workbench-mcp configuration. Edit with `workbench-mcp workspace|command`,\n\
             # or by hand (every option: config.example.toml). A running server picks up\n\
             # workspace and command changes by itself.\n\n\
             [server]\nbind = \"127.0.0.1:8787\"\npublic_url = {}\ndata_dir = {}\n",
            Value::from(public_url),
            Value::from(data_dir.to_string_lossy().as_ref())
        );
        Self {
            path: path.to_path_buf(),
            doc: text.parse().expect("starter config parses"),
        }
    }

    /// Parse and validate the edited config as the server would, projects included.
    pub fn check(&self) -> Result<Config> {
        let mut cfg: Config = toml::from_str(&self.doc.to_string())?;
        cfg.finish()?;
        crate::workspace::Workspaces::new(&cfg, None, None)?;
        Ok(cfg)
    }

    /// Validate, then write atomically (mode 600).
    pub fn save(&self) -> Result<Config> {
        let cfg = self.check()?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::util::write_private_atomic(&self.path, self.doc.to_string().as_bytes())
            .with_context(|| format!("writing {}", self.path.display()))?;
        Ok(cfg)
    }

    pub fn add_workspace(
        &mut self,
        name: &str,
        mode: Option<Mode>,
        description: Option<&str>,
        projects: &[PathBuf],
    ) -> Result<()> {
        check_name(name)?;
        if self.ws_index(name).is_some() {
            bail!("workspace '{name}' exists");
        }
        let mut t = Table::new();
        t["name"] = value(name);
        if let Some(d) = description {
            t["description"] = value(d);
        }
        t["mode"] = value(mode_str(mode.unwrap_or(Mode::ReadOnly)));
        t["projects"] = value(Array::new());
        self.workspaces().push(t);
        for p in projects {
            self.add_project(name, p, None)?;
        }
        Ok(())
    }

    /// Change a workspace's name, mode or description (`Some("")` clears it).
    pub fn set_workspace(
        &mut self,
        name: &str,
        rename: Option<&str>,
        mode: Option<Mode>,
        description: Option<&str>,
    ) -> Result<()> {
        if let Some(n) = rename {
            check_name(n)?;
            if n != name && self.ws_index(n).is_some() {
                bail!("workspace '{n}' exists");
            }
        }
        let t = self.ws(name)?;
        if let Some(n) = rename {
            t["name"] = value(n);
        }
        if let Some(m) = mode {
            t["mode"] = value(mode_str(m));
        }
        set_description(t, description);
        Ok(())
    }

    pub fn remove_workspace(&mut self, name: &str) -> Result<()> {
        let i = self.ws_index(name).with_context(|| no_ws(name))?;
        self.workspaces().remove(i);
        Ok(())
    }

    /// Add a folder to a workspace; returns its canonical path.
    pub fn add_project(
        &mut self,
        ws: &str,
        path: &Path,
        description: Option<&str>,
    ) -> Result<PathBuf> {
        let path = std::fs::canonicalize(expand(path))
            .with_context(|| format!("project folder {}", path.display()))?;
        if !path.is_dir() {
            bail!("{} is not a folder", path.display());
        }
        if self.project_pos(ws, &path)?.is_some() {
            bail!("{} is already in '{ws}'", path.display());
        }
        let arr = projects_mut(self.ws(ws)?)?;
        match description.filter(|d| !d.is_empty()) {
            Some(d) => {
                let mut p = InlineTable::new();
                p.insert("path", path.to_string_lossy().as_ref().into());
                p.insert("description", d.into());
                arr.push(p);
            }
            None => arr.push(path.to_string_lossy().as_ref()),
        }
        tidy(arr);
        Ok(path)
    }

    /// Change a project's description (`""` clears it).
    pub fn set_project(&mut self, ws: &str, path: &Path, description: &str) -> Result<()> {
        let pi = self.find_project(ws, path)?;
        let arr = projects_mut(self.ws(ws)?)?;
        let p = entry_path(arr.get(pi).expect("index")).expect("a project entry");
        if description.is_empty() {
            arr.replace(pi, p.as_str());
        } else {
            let mut t = InlineTable::new();
            t.insert("path", p.as_str().into());
            t.insert("description", description.into());
            arr.replace(pi, t);
        }
        tidy(arr);
        Ok(())
    }

    /// Remove a project; its folder may already be gone.
    pub fn remove_project(&mut self, ws: &str, path: &Path) -> Result<()> {
        let pi = self.find_project(ws, path)?;
        let arr = projects_mut(self.ws(ws)?)?;
        arr.remove(pi);
        tidy(arr);
        Ok(())
    }

    /// Allow a program in a workspace, or in every workspace (`ws = None`).
    /// The layer's existing rules for the program are replaced.
    pub fn add_command(&mut self, ws: Option<&str>, rule: &CommandRule) -> Result<()> {
        let t = rule_table(rule)?;
        let layer = self.layer(ws)?;
        layer.retain(|r| program_of(r) != Some(&rule.program));
        layer.push(t);
        if let Some(ws) = ws {
            let w = self.ws(ws)?;
            if let Some(ex) = w.get_mut("exclude_commands").and_then(Item::as_array_mut) {
                ex.retain(|v| v.as_str() != Some(&rule.program));
                if ex.is_empty() {
                    w.remove("exclude_commands");
                }
            }
        }
        Ok(())
    }

    /// Stop allowing a program in a workspace (deleting its own rules and
    /// excluding inherited ones), or remove the shared rules (`ws = None`).
    pub fn remove_command(&mut self, ws: Option<&str>, program: &str) -> Result<Removed> {
        let layer = self.layer(ws)?;
        let before = layer.len();
        layer.retain(|r| program_of(r) != Some(program));
        let had_rules = layer.len() != before;
        let Some(ws) = ws else {
            if had_rules {
                return Ok(Removed::Rules);
            }
            if standard_commands().iter().any(|r| r.program == program) {
                bail!("{program} is standard; exclude it per workspace with --workspace");
            }
            bail!("no shared rule for {program}");
        };
        let cfg: Config = {
            let mut c: Config = toml::from_str(&self.doc.to_string())?;
            c.finish()?;
            c
        };
        let wc = cfg
            .workspaces
            .iter()
            .find(|w| w.name == ws)
            .with_context(|| no_ws(ws))?;
        let inherited = effective_commands(&cfg.commands, wc)
            .iter()
            .any(|r| r.program == program);
        if !inherited {
            return if had_rules {
                Ok(Removed::Rules)
            } else {
                bail!("{program} is not allowed in workspace '{ws}'")
            };
        }
        let w = self.ws(ws)?;
        let ex = w
            .entry("exclude_commands")
            .or_insert(value(Array::new()))
            .as_array_mut()
            .context("exclude_commands must be an array")?;
        ex.push(program);
        Ok(if had_rules {
            Removed::RulesAndExcluded
        } else {
            Removed::Excluded
        })
    }

    fn workspaces(&mut self) -> &mut ArrayOfTables {
        if !self.doc.contains_key("workspace") {
            self.doc["workspace"] = Item::ArrayOfTables(ArrayOfTables::new());
        }
        self.doc["workspace"]
            .as_array_of_tables_mut()
            .expect("[[workspace]] is an array of tables")
    }

    fn ws_index(&self, name: &str) -> Option<usize> {
        self.doc
            .get("workspace")?
            .as_array_of_tables()?
            .iter()
            .position(|t| t.get("name").and_then(Item::as_str) == Some(name))
    }

    fn ws(&mut self, name: &str) -> Result<&mut Table> {
        let i = self.ws_index(name).with_context(|| no_ws(name))?;
        Ok(self.workspaces().get_mut(i).expect("index"))
    }

    /// `[[command]]`, or `[[workspace.command]]` of one workspace.
    fn layer(&mut self, ws: Option<&str>) -> Result<&mut ArrayOfTables> {
        let t: &mut Table = match ws {
            Some(w) => self.ws(w)?,
            None => self.doc.as_table_mut(),
        };
        t.entry("command")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .context("`command` must be [[command]] tables")
    }

    /// The position of the entry naming the same folder as `path`.
    fn project_pos(&mut self, ws: &str, path: &Path) -> Result<Option<usize>> {
        let want = same_folder_key(path);
        let t = self.ws(ws)?;
        Ok(t.get("projects").and_then(Item::as_array).and_then(|a| {
            a.iter()
                .position(|v| entry_path(v).is_some_and(|p| same_folder_key(Path::new(&p)) == want))
        }))
    }

    fn find_project(&mut self, ws: &str, path: &Path) -> Result<usize> {
        self.project_pos(ws, path)?.with_context(|| {
            format!(
                "{} is not a project of '{ws}'; see `workbench-mcp workspace {ws}`",
                path.display()
            )
        })
    }
}

/// A path made comparable: `~` expanded, absolute, canonical when it exists.
fn same_folder_key(p: &Path) -> PathBuf {
    let e = expand(p);
    let abs = std::path::absolute(&e).unwrap_or(e);
    std::fs::canonicalize(&abs).unwrap_or(abs)
}

fn no_ws(name: &str) -> String {
    format!("no workspace '{name}'; see `workbench-mcp workspace list`")
}

pub fn mode_str(m: Mode) -> &'static str {
    match m {
        Mode::ReadOnly => "read_only",
        Mode::ReadWrite => "read_write",
    }
}

fn set_description(t: &mut Table, d: Option<&str>) {
    match d {
        Some("") => {
            t.remove("description");
        }
        Some(d) => t["description"] = value(d),
        None => {}
    }
}

fn projects_mut(t: &mut Table) -> Result<&mut Array> {
    t.entry("projects")
        .or_insert(value(Array::new()))
        .as_array_mut()
        .context("projects must be an array")
}

fn entry_path(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.value().clone()),
        Value::InlineTable(t) => t.get("path").and_then(Value::as_str).map(String::from),
        _ => None,
    }
}

/// One entry per line.
fn tidy(arr: &mut Array) {
    for v in arr.iter_mut() {
        v.decor_mut().set_prefix("\n  ");
        v.decor_mut().set_suffix("");
    }
    arr.set_trailing("\n");
    arr.set_trailing_comma(true);
}

fn program_of(t: &Table) -> Option<&str> {
    t.get("program").and_then(Item::as_str)
}

fn rule_table(r: &CommandRule) -> Result<Table> {
    if r.program.is_empty() || r.program.contains('/') {
        bail!("give a bare program name (use --path for an absolute path)");
    }
    let mut t = Table::new();
    t["program"] = value(&r.program);
    if let Some(p) = &r.path {
        t["path"] = value(p.to_string_lossy().as_ref());
    }
    let list = |v: &[String]| value(v.iter().map(String::as_str).collect::<Array>());
    if r.read_only {
        t["read_only"] = value(true);
    }
    if !r.subcommands.is_empty() {
        t["subcommands"] = list(&r.subcommands);
    }
    if !r.deny_args.is_empty() {
        t["deny_args"] = list(&r.deny_args);
    }
    if !r.value_flags.is_empty() {
        t["value_flags"] = list(&r.value_flags);
    }
    if let Some(s) = r.timeout_secs {
        t["timeout_secs"] = value(s as i64);
    }
    if !r.pass_env.is_empty() {
        t["pass_env"] = list(&r.pass_env);
    }
    if !r.env.is_empty() {
        let mut e = InlineTable::new();
        for (k, v) in &r.env {
            e.insert(k, v.as_str().into());
        }
        t["env"] = value(e);
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(program: &str, subs: &[&str]) -> CommandRule {
        toml::from_str(&format!(
            "program = {:?}\nsubcommands = {:?}",
            program, subs
        ))
        .unwrap()
    }

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        for d in ["a", "b", "c"] {
            std::fs::create_dir(t.path().join(d)).unwrap();
        }
        let path = t.path().join("config.toml");
        let mut doc = ConfigDoc::create(&path, "https://w.example.com", &t.path().join("data"));
        doc.add_workspace("main", Some(Mode::ReadWrite), None, &[t.path().join("a")])
            .unwrap();
        doc.save().unwrap();
        (t, path)
    }

    #[test]
    fn workspace_and_project_crud_keeps_comments() {
        let (t, path) = setup();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("\n# my note\n[limits]\nmax_output_chars = 20000\n");
        std::fs::write(&path, &text).unwrap();

        let mut d = ConfigDoc::open(&path).unwrap();
        d.add_workspace("side", None, Some("Docs only"), &[t.path().join("b")])
            .unwrap();
        assert!(d.add_workspace("Side", None, None, &[]).is_ok());
        assert!(d.add_workspace("side", None, None, &[]).is_err());
        assert!(d.add_workspace("my side", None, None, &[]).is_err());
        d.remove_workspace("Side").unwrap();
        let c = std::fs::canonicalize(t.path().join("c")).unwrap();
        assert_eq!(
            d.add_project("side", &t.path().join("c"), Some("the docs"))
                .unwrap(),
            c
        );
        assert!(d.add_project("side", &t.path().join("b/"), None).is_err());
        d.add_project("side", &t.path().join("a"), None).unwrap();
        d.set_project("side", &t.path().join("b"), "B things")
            .unwrap();
        d.set_workspace("main", Some("primary"), None, Some("Main code"))
            .unwrap();
        let cfg = d.save().unwrap();
        assert_eq!(cfg.workspaces.len(), 2);
        let side = cfg.workspaces[1].projects();
        assert_eq!(side.len(), 3);
        assert_eq!(side[0].description.as_deref(), Some("B things"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# my note") && text.contains("max_output_chars = 20000"));

        let mut d = ConfigDoc::open(&path).unwrap();
        d.remove_project("primary", &c).unwrap_err();
        d.set_project("side", &c, "").unwrap();
        std::fs::remove_dir(&c).unwrap();
        d.remove_project("side", &c).unwrap();
        d.remove_workspace("side").unwrap();
        assert!(d.remove_workspace("side").is_err());
        let cfg = d.save().unwrap();
        assert_eq!(cfg.workspaces.len(), 1);
        assert_eq!(cfg.workspaces[0].name, "primary");
    }

    #[test]
    fn command_layers_via_cli() {
        let (_t, path) = setup();
        let mut d = ConfigDoc::open(&path).unwrap();
        d.add_command(None, &rule("echo", &[])).unwrap();
        d.add_command(Some("main"), &rule("cat", &["x"])).unwrap();
        assert_eq!(
            d.remove_command(Some("main"), "git").unwrap(),
            Removed::Excluded
        );
        assert_eq!(
            d.remove_command(Some("main"), "cat").unwrap(),
            Removed::Rules
        );
        assert_eq!(
            d.remove_command(Some("main"), "echo").unwrap(),
            Removed::Excluded
        );
        assert!(d.remove_command(Some("main"), "echo").is_err());
        assert!(d.remove_command(None, "git").is_err());
        let cfg = d.save().unwrap();
        let w = &cfg.workspaces[0];
        assert_eq!(w.exclude_commands, ["git", "echo"]);
        assert!(effective_commands(&cfg.commands, w).is_empty());

        let mut d = ConfigDoc::open(&path).unwrap();
        d.add_command(Some("main"), &rule("git", &["status"]))
            .unwrap();
        let cfg = d.save().unwrap();
        let rules = effective_commands(&cfg.commands, &cfg.workspaces[0]);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].subcommands, ["status"]);
        assert_eq!(cfg.workspaces[0].exclude_commands, ["echo"]);
    }
}
