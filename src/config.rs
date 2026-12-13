//! TOML configuration. Secrets live in `auth.toml`, not here.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Only read/search tools, and only commands whose rule is `read_only = true`.
    ReadOnly,
    /// Read, edit/write files, and every allowlisted command.
    ReadWrite,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub limits: Limits,
    /// `[[workspace]]` entries: what a connector can be granted.
    #[serde(rename = "workspace")]
    pub workspaces: Vec<WorkspaceConfig>,
    #[serde(default)]
    pub deny: DenyConfig,
    /// `[[command]]` rules added to the standard set in every workspace.
    #[serde(default, rename = "command")]
    pub commands: Vec<CommandRule>,
    #[serde(default)]
    pub oauth: OAuthConfig,
    #[serde(default)]
    pub context: ContextConfig,
    #[serde(default)]
    pub memory: MemoryConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// The public HTTPS origin Cloudflare Tunnel serves, e.g. `https://workbench.example.com`.
    pub public_url: String,
    /// Where `auth.toml`, `state.json`, `audit.log` and the kill-switch files live.
    pub data_dir: PathBuf,
    /// Default mode of a workspace that sets none.
    #[serde(default = "default_mode")]
    pub mode: Mode,
    /// Refuse to bind a non-loopback address unless this is true.
    #[serde(default)]
    pub allow_non_loopback: bool,
    /// Browser origins, besides public_url, allowed to send requests.
    #[serde(default = "default_origins")]
    pub allowed_origins: Vec<String>,
}

/// Throughput and resource limits; `0` means sized from the machine. See docs/configuration.md.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Cap on the text returned by one tool call (characters, ~4 per token).
    pub max_output_chars: usize,
    pub default_read_lines: usize,
    pub max_read_lines: usize,
    pub max_file_bytes: u64,
    pub max_write_bytes: usize,
    /// Must be well above `max_write_bytes`: JSON escaping can double a file.
    pub request_body_bytes: usize,
    pub tool_calls_per_minute: u32,
    pub command_timeout_secs: u64,
    pub max_command_timeout_secs: u64,
    /// Keep under the proxy's response limit (Cloudflare: 100 s).
    pub command_wait_secs: u64,
    pub max_concurrent_commands: usize,
    pub capture_bytes: usize,
    pub output_store_entries: usize,
    pub output_store_bytes: usize,
    pub max_concurrent_tools: usize,
    pub max_inflight_requests: usize,
    pub runtime_threads: usize,
    pub walk_budget_secs: u64,
    pub search_scan_mb: u64,
    pub command_nice: i32,
    pub command_max_memory_mb: u64,
    pub command_max_file_mb: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_output_chars: 40_000,
            default_read_lines: 1_000,
            max_read_lines: 5_000,
            max_file_bytes: 16 * MIB as u64,
            max_write_bytes: 8 * MIB,
            request_body_bytes: 24 * MIB,
            tool_calls_per_minute: 600,
            command_timeout_secs: 300,
            max_command_timeout_secs: 3600,
            command_wait_secs: 50,
            max_concurrent_commands: 0,
            capture_bytes: 8 * MIB,
            output_store_entries: 32,
            output_store_bytes: 0,
            max_concurrent_tools: 0,
            max_inflight_requests: 0,
            runtime_threads: 0,
            walk_budget_secs: 60,
            search_scan_mb: 4096,
            command_nice: 10,
            command_max_memory_mb: 0,
            command_max_file_mb: 16 * 1024,
        }
    }
}

const MIB: usize = 1024 * 1024;

/// The CPUs and RAM this process may use (cgroup limits included), for
/// sizing the limits left at 0.
#[derive(Debug, Clone, Copy)]
pub struct Machine {
    pub cpus: usize,
    pub ram_mb: u64,
}

impl Machine {
    pub fn detect() -> Self {
        let cpus = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
        let total = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("MemTotal:")?
                    .trim()
                    .strip_suffix("kB")?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
        });
        // "max" (no limit) does not parse and is ignored.
        let cgroup = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let ram_mb = match (total.map(|kb| kb / 1024), cgroup.map(|b| b / MIB as u64)) {
            (Some(t), Some(c)) => t.min(c),
            (t, c) => t.or(c).unwrap_or(4096),
        };
        Self { cpus, ram_mb }
    }
}

impl Limits {
    /// Replace every 0 ("auto") with a value sized for `m`.
    pub fn resolve(&mut self, m: Machine) {
        fn auto(v: &mut usize, x: usize) {
            if *v == 0 {
                *v = x;
            }
        }
        auto(&mut self.max_concurrent_commands, m.cpus.clamp(4, 16));
        auto(&mut self.max_concurrent_tools, (m.cpus * 4).clamp(16, 64));
        let slots = self.max_concurrent_commands + self.max_concurrent_tools;
        auto(&mut self.max_inflight_requests, 2 * slots + 16);
        auto(&mut self.runtime_threads, m.cpus.clamp(2, 8));
        let ram_share = usize::try_from((m.ram_mb / 128).clamp(64, 256)).unwrap_or(64);
        auto(&mut self.output_store_bytes, ram_share * MIB);
    }

    /// One line for `server_info`, so agents size their calls right.
    pub fn summary(&self) -> String {
        format!(
            "limits: output {} chars/call, read_file {} lines by default (max {}), \
             {} commands at once, command timeout {}s (max {}s), a call waits {}s then \
             the command runs on\n",
            self.max_output_chars,
            self.default_read_lines,
            self.max_read_lines,
            self.max_concurrent_commands,
            self.command_timeout_secs,
            self.max_command_timeout_secs,
            self.command_wait_secs
        )
    }
}

/// A workspace: projects, a mode and a command allowlist, granted to a
/// connector as a whole.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    pub name: String,
    #[serde(default)]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub projects: Vec<ProjectEntry>,
    /// Old single-root form; `Config::finish` folds these into one workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Programs dropped from the inherited rules.
    #[serde(default)]
    pub exclude_commands: Vec<String>,
    #[serde(default, rename = "command")]
    pub commands: Vec<CommandRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ProjectEntry {
    Path(PathBuf),
    Named(Project),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub name: String,
    pub path: PathBuf,
}

impl WorkspaceConfig {
    /// Projects with their names (after `Config::finish`, every entry is named).
    pub fn projects(&self) -> Vec<Project> {
        self.projects
            .iter()
            .map(|p| match p {
                ProjectEntry::Named(p) => p.clone(),
                ProjectEntry::Path(path) => Project {
                    name: project_name(path),
                    path: path.clone(),
                },
            })
            .collect()
    }

    pub fn mode(&self, default: Mode) -> Mode {
        self.mode.unwrap_or(default)
    }
}

fn project_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| "root".into(), |n| n.to_string_lossy().into_owned())
}

/// Standard rules every workspace inherits (see docs/commands.md).
pub fn standard_commands() -> Vec<CommandRule> {
    #[derive(Deserialize)]
    struct F {
        command: Vec<CommandRule>,
    }
    toml::from_str::<F>(STANDARD_COMMANDS_TOML)
        .expect("built-in rules parse")
        .command
}

/// The rules in effect in `ws`: standard, then `[[command]]`, then the
/// workspace's own; a layer's rules for a program replace that program's
/// rules from the layers below, and `exclude_commands` drops programs.
pub fn effective_commands(shared: &[CommandRule], ws: &WorkspaceConfig) -> Vec<CommandRule> {
    let mut out = standard_commands();
    for layer in [shared, ws.commands.as_slice()] {
        let progs: Vec<&str> = layer.iter().map(|r| r.program.as_str()).collect();
        out.retain(|r| !progs.contains(&r.program.as_str()));
        out.extend(layer.iter().cloned());
    }
    out.retain(|r| !ws.exclude_commands.contains(&r.program));
    out
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct DenyConfig {
    /// Glob patterns (relative to each root) that file tools never read, list,
    /// search or write. Replacing this list removes the defaults; prefer `extra`.
    pub patterns: Vec<String>,
    pub extra: Vec<String>,
}

impl Default for DenyConfig {
    fn default() -> Self {
        Self {
            patterns: default_deny_patterns(),
            extra: vec![],
        }
    }
}

pub fn default_deny_patterns() -> Vec<String> {
    [
        "**/.env",
        "**/.env.*",
        "**/*.env",
        "**/.git",
        "**/.git/**",
        "**/.ssh/**",
        "**/.gnupg/**",
        "**/.aws/**",
        "**/.azure/**",
        "**/.kube/**",
        "**/.docker/config.json",
        "**/.netrc",
        "**/.npmrc",
        "**/.pypirc",
        "**/.git-credentials",
        "**/*.pem",
        "**/*.key",
        "**/*.p12",
        "**/*.pfx",
        "**/*.kdbx",
        "**/id_rsa*",
        "**/id_ecdsa*",
        "**/id_ed25519*",
        "**/*.tfstate",
        "**/*.tfstate.*",
        "**/credentials",
        "**/credentials.json",
        "**/secrets.yaml",
        "**/secrets.yml",
        "**/*.sqlite-wal",
        // Agent state: tokens, MCP server credentials, transcripts.
        "**/.claude.json",
        "**/.claude.json.*",
        "**/.claude/.credentials.json",
        "**/.claude/settings.local.json",
        "**/.claude/**/*.jsonl",
        "**/.codex/auth.json",
        "**/.codex/**/*.jsonl",
        "**/.gemini/oauth_creds.json",
        "**/.gemini/google_accounts.json",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRule {
    /// Program name looked up on PATH at startup, e.g. `git`, `cargo`.
    pub program: String,
    /// Optional absolute path; otherwise resolved from PATH once at startup.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// If non-empty, the first argument must be one of these.
    #[serde(default)]
    pub subcommands: Vec<String>,
    /// Arguments refused anywhere in the argv. `--foo` also blocks `--foo=...`.
    #[serde(default)]
    pub deny_args: Vec<String>,
    /// Short options that take a value, so `-mnew` reads as `-m new`.
    #[serde(default)]
    pub value_flags: Vec<String>,
    /// Allowed in `read_only` mode too.
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Extra environment for this program (the server's own env is NOT inherited).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Names of server environment variables to pass through, e.g. `RUSTUP_HOME`.
    #[serde(default)]
    pub pass_env: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct OAuthConfig {
    /// Only these (and loopback, if allowed) can receive an authorization code.
    pub allowed_redirect_uris: Vec<String>,
    /// `http://localhost:<port>` redirects for CLI and IDE agents.
    pub allow_loopback_redirects: bool,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub max_clients: usize,
    pub registrations_per_hour: u32,
    /// Failed owner logins allowed per 15 minutes before the login form locks.
    pub max_login_failures: u32,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            allowed_redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".into()],
            allow_loopback_redirects: true,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            max_clients: 20,
            registrations_per_hour: 20,
            max_login_failures: 5,
        }
    }
}

/// Profiles of agent instruction files served by `agent_context`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ContextConfig {
    pub enabled: bool,
    /// Bigger files are listed but not returned.
    pub max_file_bytes: u64,
    /// Profile used when the connected agent matches no profile.
    pub default_profile: String,
    /// Replaces a built-in profile of the same name.
    pub profiles: BTreeMap<String, ContextProfile>,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_bytes: 64 * 1024,
            default_profile: "generic".into(),
            profiles: BTreeMap::new(),
        }
    }
}

/// Who shares a session-memory book.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryScope {
    /// One book per OAuth client (each connector / app registration). Safest.
    Client,
    /// One book per agent profile (e.g. Claude Code and claude.ai share "claude").
    Agent,
}

/// `session_memory` tool: short notes each connected agent keeps about its
/// own past sessions, stored in `data_dir/memory/` (0600). Never file contents.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct MemoryConfig {
    pub enabled: bool,
    pub scope: MemoryScope,
    /// Oldest sessions are dropped beyond this many per book.
    pub max_sessions: usize,
    /// Sessions not updated for this many days are dropped (0 = keep).
    pub max_age_days: u64,
    /// Size of the recall list an agent gets by default.
    pub recall_chars: usize,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scope: MemoryScope::Client,
            max_sessions: 50,
            max_age_days: 90,
            recall_chars: 1800,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextProfile {
    /// The agent's per-user directory, e.g. `~/.claude` or `~/.codex`.
    #[serde(default)]
    pub home_dir: Option<PathBuf>,
    /// Globs relative to `home_dir`.
    #[serde(default)]
    pub user_files: Vec<String>,
    /// Globs relative to the workspace root. Globs without `*` are also looked
    /// up in every directory from the root down to the path you work in.
    #[serde(default)]
    pub project_files: Vec<String>,
    /// Claude Code auto-memory: `<home_dir>/projects/<encoded root>/memory/*.md`.
    #[serde(default)]
    pub claude_auto_memory: bool,
    /// Case-insensitive words matched against the connecting OAuth client's
    /// name, client id and redirect host to pick this profile automatically.
    #[serde(default)]
    pub match_clients: Vec<String>,
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

pub fn builtin_profiles() -> BTreeMap<String, ContextProfile> {
    let p = |home: Option<&str>, user: &[&str], project: &[&str], mem: bool, m: &[&str]| {
        ContextProfile {
            home_dir: home.map(PathBuf::from),
            user_files: strs(user),
            project_files: strs(project),
            claude_auto_memory: mem,
            match_clients: strs(m),
        }
    };
    let mut out = BTreeMap::new();
    out.insert(
        "claude".into(),
        p(
            Some("~/.claude"),
            &[
                "CLAUDE.md",
                "rules/**/*.md",
                "agents/*.md",
                "commands/**/*.md",
                "skills/*/SKILL.md",
                "output-styles/*.md",
            ],
            &[
                "CLAUDE.md",
                "CLAUDE.local.md",
                ".claude/CLAUDE.md",
                ".claude/rules/**/*.md",
                ".claude/agents/*.md",
                ".claude/commands/**/*.md",
                ".claude/skills/*/SKILL.md",
            ],
            true,
            &["claude", "anthropic"],
        ),
    );
    out.insert(
        "codex".into(),
        p(
            Some("~/.codex"),
            &["AGENTS.md", "AGENTS.override.md", "prompts/*.md"],
            &["AGENTS.override.md", "AGENTS.md"],
            false,
            &["codex", "openai", "chatgpt"],
        ),
    );
    out.insert(
        "gemini".into(),
        p(
            Some("~/.gemini"),
            &["GEMINI.md", "commands/**/*.md"],
            &["GEMINI.md", "AGENTS.md"],
            false,
            &["gemini", "google"],
        ),
    );
    out.insert(
        "cursor".into(),
        p(
            None,
            &[],
            &[
                ".cursor/rules/**/*.mdc",
                ".cursor/rules/**/*.md",
                ".cursorrules",
                "AGENTS.md",
            ],
            false,
            &["cursor"],
        ),
    );
    out.insert(
        "copilot".into(),
        p(
            None,
            &[],
            &[
                ".github/copilot-instructions.md",
                ".github/instructions/**/*.instructions.md",
                ".github/prompts/*.prompt.md",
                "AGENTS.md",
            ],
            false,
            &["copilot", "visual studio code", "vscode", "vs code"],
        ),
    );
    out.insert(
        "windsurf".into(),
        p(
            None,
            &[],
            &[".windsurf/rules/**/*.md", ".windsurfrules", "AGENTS.md"],
            false,
            &["windsurf", "codeium"],
        ),
    );
    out.insert("generic".into(), p(None, &[], &["AGENTS.md"], false, &[]));
    out
}

impl ContextConfig {
    pub fn profile(&self, name: &str) -> Option<ContextProfile> {
        self.profiles
            .get(name)
            .cloned()
            .or_else(|| builtin_profiles().remove(name))
    }

    /// All profile names, yours first-class with the built-ins.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = builtin_profiles().into_keys().collect();
        for k in self.profiles.keys() {
            if !v.contains(k) {
                v.push(k.clone());
            }
        }
        v.sort();
        v
    }

    /// Pick a profile from what the OAuth client told us about itself.
    pub fn detect(&self, hints: &[String]) -> String {
        let hints: Vec<String> = hints.iter().map(|h| h.to_lowercase()).collect();
        for name in self.names() {
            if let Some(p) = self.profile(&name) {
                if p.match_clients
                    .iter()
                    .any(|m| hints.iter().any(|h| h.contains(&m.to_lowercase())))
                {
                    return name;
                }
            }
        }
        self.default_profile.clone()
    }
}

/// Context files must be text instruction files, never config or state:
/// `.md`, `.mdc`, or a known rules file name.
pub fn context_name_ok(name: &str) -> bool {
    name.ends_with(".md")
        || name.ends_with(".mdc")
        || matches!(name, ".cursorrules" | ".windsurfrules" | ".clinerules")
}

fn default_bind() -> SocketAddr {
    "127.0.0.1:8787".parse().unwrap()
}
fn default_mode() -> Mode {
    Mode::ReadOnly
}
fn default_origins() -> Vec<String> {
    vec!["https://claude.ai".into()]
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

/// `$XDG_*_HOME`, used only when it is set to an absolute path (as the XDG
/// spec says); otherwise `~/<fallback>`.
fn xdg(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home_dir().join(fallback))
}

pub fn default_config_path() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config").join("workbench-mcp/config.toml")
}

pub fn default_data_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("workbench-mcp")
}

/// Expand a leading `~/`.
pub fn expand(p: &Path) -> PathBuf {
    if let Ok(rest) = p.strip_prefix("~") {
        home_dir().join(rest)
    } else {
        p.to_path_buf()
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.finish()?;
        Ok(cfg)
    }

    /// Expand `~`, fold the old `[[workspace]] name/path` form into one
    /// workspace "default", name every project, then validate.
    pub fn finish(&mut self) -> Result<()> {
        self.server.data_dir = expand(&self.server.data_dir);
        let legacy = self.workspaces.iter().filter(|w| w.path.is_some()).count();
        if legacy > 0 {
            if legacy != self.workspaces.len()
                || self.workspaces.iter().any(|w| {
                    !w.projects.is_empty()
                        || w.mode.is_some()
                        || !w.commands.is_empty()
                        || !w.exclude_commands.is_empty()
                })
            {
                bail!("[[workspace]] uses either `projects` (current form) or only name/path (old form), not both");
            }
            let projects = self
                .workspaces
                .drain(..)
                .map(|w| {
                    ProjectEntry::Named(Project {
                        name: w.name,
                        path: w.path.unwrap_or_default(),
                    })
                })
                .collect();
            self.workspaces.push(WorkspaceConfig {
                name: "default".into(),
                mode: None,
                projects,
                path: None,
                exclude_commands: vec![],
                commands: vec![],
            });
        }
        for w in &mut self.workspaces {
            w.projects = w
                .projects()
                .into_iter()
                .map(|p| {
                    ProjectEntry::Named(Project {
                        name: p.name,
                        path: expand(&p.path),
                    })
                })
                .collect();
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<()> {
        let u = url::Url::parse(&self.server.public_url).context("server.public_url")?;
        let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1"));
        if u.scheme() != "https" && !local {
            bail!("server.public_url must be https:// (Cloudflare Tunnel gives you TLS)");
        }
        if u.path() != "/" && !u.path().is_empty() {
            bail!(
                "server.public_url must be an origin without a path, e.g. https://workbench.example.com"
            );
        }
        if !self.server.bind.ip().is_loopback() && !self.server.allow_non_loopback {
            bail!(
                "server.bind {} is not loopback; cloudflared connects locally, so bind 127.0.0.1 \
                 (set allow_non_loopback = true only if you really mean it, e.g. inside Docker)",
                self.server.bind
            );
        }
        if self.workspaces.is_empty() {
            bail!("at least one [[workspace]] is required");
        }
        let ok_name = |n: &str| {
            !n.is_empty()
                && n.len() <= 40
                && n.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        let mut ws_names = std::collections::HashSet::new();
        let mut project_names = std::collections::HashSet::new();
        for w in &self.workspaces {
            if !ok_name(&w.name) || !ws_names.insert(&w.name) {
                bail!(
                    "workspace '{}': names must be unique and use letters, digits, '-', '_', '.'",
                    w.name
                );
            }
            if w.projects.is_empty() {
                bail!("workspace '{}' has no projects", w.name);
            }
            for p in w.projects() {
                if !ok_name(&p.name) || !project_names.insert(p.name.clone()) {
                    bail!(
                        "project '{}' (workspace '{}'): project names must be unique across \
                         all workspaces and use letters, digits, '-', '_', '.'; \
                         give one a name: {{ name = \"x\", path = \"...\" }}",
                        p.name,
                        w.name
                    );
                }
                if !p.path.is_absolute() {
                    bail!("project path {} must be absolute", p.path.display());
                }
                if p.path == Path::new("/") {
                    bail!("refusing to expose / as a project");
                }
            }
        }
        let l = &self.limits;
        if l.max_output_chars < 1000 {
            bail!("limits.max_output_chars must be >= 1000");
        }
        if !(0..=19).contains(&l.command_nice) {
            bail!("limits.command_nice must be 0-19");
        }
        if l.walk_budget_secs == 0 || l.search_scan_mb == 0 || l.default_read_lines == 0 {
            bail!("limits.walk_budget_secs, search_scan_mb and default_read_lines must be > 0");
        }
        if l.request_body_bytes <= l.max_write_bytes {
            bail!("limits.request_body_bytes must be larger than max_write_bytes");
        }
        for o in &self.server.allowed_origins {
            let u = url::Url::parse(o).with_context(|| format!("server.allowed_origins {o}"))?;
            if u.origin().ascii_serialization() != *o {
                bail!("server.allowed_origins entries are bare origins like https://claude.ai (got {o})");
            }
        }
        for u in &self.oauth.allowed_redirect_uris {
            let p = url::Url::parse(u).with_context(|| format!("oauth redirect {u}"))?;
            if p.scheme() != "https" || p.fragment().is_some() {
                bail!("oauth.allowed_redirect_uris must be https without a fragment (got {u})");
            }
        }
        if !self.context.names().contains(&self.context.default_profile) {
            bail!(
                "context.default_profile '{}' is not a profile",
                self.context.default_profile
            );
        }
        for (name, p) in &self.context.profiles {
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
            {
                bail!("context profile names use a-z, 0-9, '-', '_' (got {name})");
            }
            for g in p.user_files.iter().chain(&p.project_files) {
                let last = g.rsplit('/').next().unwrap_or(g);
                if g.starts_with('/') || g.split('/').any(|c| c == "..") || !context_name_ok(last) {
                    bail!(
                        "context.profiles.{name}: globs must be relative and name .md/.mdc or \
                         .cursorrules-style files only (got {g})"
                    );
                }
            }
        }
        let m = &self.memory;
        if m.max_sessions == 0 || m.max_sessions > 1000 {
            bail!("memory.max_sessions must be 1..=1000");
        }
        if !(300..=20_000).contains(&m.recall_chars) {
            bail!("memory.recall_chars must be 300..=20000");
        }
        let ws_rules = self.workspaces.iter().flat_map(|w| &w.commands);
        for c in self.commands.iter().chain(ws_rules) {
            if c.program.is_empty() || c.program.contains('/') {
                bail!("command.program must be a bare name; use `path` for an absolute path");
            }
        }
        Ok(())
    }

    /// Issuer / public origin without trailing slash.
    pub fn public_origin(&self) -> String {
        match url::Url::parse(&self.server.public_url) {
            Ok(u) => u.origin().ascii_serialization(),
            Err(_) => self.server.public_url.trim_end_matches('/').to_string(),
        }
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.public_origin())
    }
}

/// A starter config written by `init`: one workspace with these projects.
pub fn starter_config(
    public_url: &str,
    data_dir: &Path,
    workspace: &str,
    projects: &[PathBuf],
) -> String {
    let q = |v: &str| toml::Value::String(v.into()).to_string();
    let mut s = String::new();
    let _ = write!(
        s,
        "# workbench-mcp configuration. Every option: config.example.toml and docs/configuration.md.\n\n\
         [server]\nbind = \"127.0.0.1:8787\"\npublic_url = {}\ndata_dir = {}\n\n\
         # A connector is granted whole workspaces when you approve it. Paths look like\n\
         # @project/src/main.rs; with one project, plain relative paths work.\n\
         [[workspace]]\nname = {}\n\
         # read_only: list/read/search + read-only commands. read_write: also edit files and run every allowed command.\n\
         mode = \"read_only\"\nprojects = [\n",
        q(public_url),
        q(&data_dir.to_string_lossy()),
        q(workspace)
    );
    let mut names: Vec<String> = vec![];
    for p in projects {
        let base = project_name(p);
        let name = (1..)
            .map(|k| {
                if k == 1 {
                    base.clone()
                } else {
                    format!("{base}{k}")
                }
            })
            .find(|n| !names.contains(n))
            .unwrap_or(base);
        names.push(name.clone());
        let _ = writeln!(
            s,
            "  {{ name = {}, path = {} }},",
            q(&name),
            q(&p.to_string_lossy())
        );
    }
    s.push_str(
        "]\n\
         # The standard git rules are inherited (`workbench-mcp check` lists them).\n\
         # exclude_commands = [\"git\"]\n\
         # [[workspace.command]]\n\
         # program = \"cargo\"\n\
         # subcommands = [\"check\", \"build\", \"test\", \"clippy\", \"fmt\"]\n\
         # deny_args = [\"--config\", \"-Z\"]\n\
         # pass_env = [\"RUSTUP_HOME\", \"CARGO_HOME\"]\n",
    );
    s
}

/// Rules every workspace inherits. Global git options (-c, -C, --git-dir…)
/// only work before the subcommand, and the subcommand must come first, so
/// they cannot be passed; the long forms stay denied as a belt-and-braces.
/// `commit` has its own rule because there -n means --no-verify.
pub const STANDARD_COMMANDS_TOML: &str = r#"
[[command]]
program = "git"
read_only = true
subcommands = ["status", "diff", "log", "show", "blame", "ls-files", "ls-tree", "rev-parse", "rev-list", "merge-base", "describe", "shortlog", "show-ref", "for-each-ref", "cat-file", "grep"]
deny_args = ["--output", "--ext-diff", "--textconv", "--filters", "--exec", "--exec-path", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "--no-index", "--open-files-in-pager", "-O"]

[[command]]
program = "git"
subcommands = ["add", "restore", "switch", "checkout", "stash", "branch", "mv", "rm", "reset", "tag", "merge", "cherry-pick", "revert"]
deny_args = ["--output", "--exec", "--exec-path", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "--no-verify"]

[[command]]
program = "git"
subcommands = ["commit"]
deny_args = ["--output", "--exec", "--exec-path", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "--no-verify", "-n"]
value_flags = ["-m", "-F", "-C", "-c", "-t"]
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_is_valid() {
        let mut cfg: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        cfg.finish().unwrap();
        assert_eq!(cfg.workspaces.len(), 2);
        let personal = effective_commands(&cfg.commands, &cfg.workspaces[0]);
        assert!(personal.iter().any(|r| r.program == "git"));
        let client = effective_commands(&cfg.commands, &cfg.workspaces[1]);
        assert!(client.iter().all(|r| r.program != "git"));
    }

    fn parse(ws: &str) -> Result<Config> {
        let mut c: Config = toml::from_str(&format!(
            "[server]\npublic_url='https://x.example'\ndata_dir='/tmp/d'\n{ws}"
        ))?;
        c.finish()?;
        Ok(c)
    }

    #[test]
    fn old_workspace_form_becomes_one_workspace() {
        let c = parse(
            "[[workspace]]\nname='a'\npath='/tmp/a'\n[[workspace]]\nname='b'\npath='/tmp/b'\n",
        )
        .unwrap();
        assert_eq!(c.workspaces.len(), 1);
        assert_eq!(c.workspaces[0].name, "default");
        let names: Vec<String> = c.workspaces[0]
            .projects()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["a", "b"]);
        assert!(parse("[[workspace]]\nname='a'\npath='/tmp/a'\nprojects=['/tmp/b']\n").is_err());
    }

    #[test]
    fn project_names_are_unique_across_workspaces() {
        let two = "[[workspace]]\nname='w1'\nprojects=['/x/api']\n[[workspace]]\nname='w2'\nprojects=['/y/api']\n";
        assert!(parse(two).is_err());
        let named = two.replace("['/y/api']", "[{ name = 'api2', path = '/y/api' }]");
        assert!(parse(&named).is_ok());
        assert!(parse("[[workspace]]\nname='w'\nprojects=[]\n").is_err());
    }

    #[test]
    fn command_layers_replace_by_program() {
        let c = parse(
            "[[command]]\nprogram='cargo'\nsubcommands=['build']\n\
             [[workspace]]\nname='w'\nprojects=['/x/a']\nexclude_commands=['cargo']\n\
             [[workspace.command]]\nprogram='git'\nread_only=true\nsubcommands=['status']\n",
        )
        .unwrap();
        let rules = effective_commands(&c.commands, &c.workspaces[0]);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].subcommands, ["status"]);
        assert_eq!(standard_commands().len(), 3);
    }

    #[test]
    fn auto_limits_scale_with_the_machine() {
        let small = Machine {
            cpus: 2,
            ram_mb: 2048,
        };
        let big = Machine {
            cpus: 32,
            ram_mb: 128 * 1024,
        };
        let mut a = Limits::default();
        a.resolve(small);
        assert_eq!(
            (
                a.max_concurrent_commands,
                a.max_concurrent_tools,
                a.runtime_threads
            ),
            (4, 16, 2)
        );
        assert_eq!(a.max_inflight_requests, 2 * (4 + 16) + 16);
        assert_eq!(a.output_store_bytes, 64 * MIB);
        let mut b = Limits::default();
        b.resolve(big);
        assert_eq!(
            (
                b.max_concurrent_commands,
                b.max_concurrent_tools,
                b.runtime_threads
            ),
            (16, 64, 8)
        );
        assert_eq!(b.output_store_bytes, 256 * MIB);
        let mut c = Limits {
            max_concurrent_commands: 2,
            ..Limits::default()
        };
        c.resolve(big);
        assert_eq!(c.max_concurrent_commands, 2);
    }

    #[test]
    fn public_origin_matches_what_browsers_send() {
        let mut c: Config = toml::from_str(
            "[server]\npublic_url='https://Workbench.Example.com:443/'\ndata_dir='/tmp/d'\n[[workspace]]\nname='w'\nprojects=['/tmp']\n",
        )
        .unwrap();
        assert_eq!(c.public_origin(), "https://workbench.example.com");
        c.server.public_url = "https://workbench.example.com:8443".into();
        assert_eq!(c.public_origin(), "https://workbench.example.com:8443");
    }

    #[test]
    fn rejects_unsafe_settings() {
        let base = |extra: &str| {
            format!("[server]\npublic_url='https://x.example'\ndata_dir='/tmp/d'\n{extra}\n[[workspace]]\nname='w'\nprojects=['/tmp']\n")
        };
        let check = |t: String| {
            let mut c: Config = toml::from_str(&t).unwrap();
            c.finish()
        };
        assert!(check(base("")).is_ok());
        assert!(check(base("bind='0.0.0.0:8787'")).is_err());
        assert!(check(base("").replace("https://x.example", "http://x.example")).is_err());
        assert!(check(base("").replace("['/tmp']", "['/']")).is_err());
        assert!(check(base("allowed_origins=['https://a.example/x']")).is_err());
    }
}
