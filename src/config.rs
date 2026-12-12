//! Configuration file (TOML). Nothing secret lives here: the owner password hash
//! and TOTP secret are in `auth.toml` inside `data_dir` (mode 0600).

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
    /// `[[workspace]]` entries. Every file operation is confined to these roots.
    pub workspace: Vec<Root>,
    #[serde(default)]
    pub deny: DenyConfig,
    /// `[[command]]` allowlist rules. Empty = `run_command` refuses everything.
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
    /// The public HTTPS origin Cloudflare Tunnel serves, e.g. `https://mcp.example.com`.
    pub public_url: String,
    /// Where `auth.toml`, `state.json`, `audit.log` and the kill-switch files live.
    pub data_dir: PathBuf,
    #[serde(default = "default_mode")]
    pub mode: Mode,
    /// Refuse to bind a non-loopback address unless this is true.
    #[serde(default)]
    pub allow_non_loopback: bool,
    /// Extra browser origins allowed to send requests (rarely needed).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Hard cap on the text returned by any tool call (characters).
    pub max_output_chars: usize,
    pub default_read_lines: usize,
    pub max_read_lines: usize,
    /// Files bigger than this are not read or searched.
    pub max_file_bytes: u64,
    pub max_write_bytes: usize,
    pub request_body_bytes: usize,
    pub tool_calls_per_minute: u32,
    pub command_timeout_secs: u64,
    pub max_command_timeout_secs: u64,
    pub max_concurrent_commands: usize,
    /// Per-stream capture cap for command output kept in memory.
    pub capture_bytes: usize,
    /// How many full command outputs are kept for `read_output`.
    pub output_store_entries: usize,
    /// Total bytes those stored outputs may use (oldest dropped first).
    pub output_store_bytes: usize,
    /// File tools (read, search, list, patch…) running at once; more wait.
    pub max_concurrent_tools: usize,
    /// HTTP requests handled at once; more get 503 right away.
    pub max_inflight_requests: usize,
    /// Wall-clock budget for one directory walk (search, list_dir).
    pub walk_budget_secs: u64,
    /// Scheduling priority of commands (`nice`, 0-19); builds then never
    /// starve your desktop or the server itself.
    pub command_nice: i32,
    /// Address-space limit per command process in MiB (`RLIMIT_AS`, 0 = off).
    /// Off by default: compilers and JIT runtimes reserve far more virtual
    /// memory than they use.
    pub command_max_memory_mb: u64,
    /// Largest file a command may write, in MiB (`RLIMIT_FSIZE`, 0 = off).
    pub command_max_file_mb: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_output_chars: 24_000,
            default_read_lines: 400,
            max_read_lines: 2_000,
            max_file_bytes: 4 * 1024 * 1024,
            max_write_bytes: 2 * 1024 * 1024,
            request_body_bytes: 4 * 1024 * 1024,
            tool_calls_per_minute: 240,
            command_timeout_secs: 120,
            max_command_timeout_secs: 900,
            max_concurrent_commands: 4,
            capture_bytes: 8 * 1024 * 1024,
            output_store_entries: 32,
            output_store_bytes: 64 * 1024 * 1024,
            max_concurrent_tools: 8,
            max_inflight_requests: 32,
            walk_budget_secs: 20,
            command_nice: 10,
            command_max_memory_mb: 0,
            command_max_file_mb: 4096,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub name: String,
    pub path: PathBuf,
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
    /// Exact redirect URIs for hosted agents (web apps). Only these and, if
    /// enabled, loopback URIs can receive an authorization code, so only the
    /// apps you list here can ever finish connecting.
    pub allowed_redirect_uris: Vec<String>,
    /// Allow `http://localhost:<any port>/...` and `http://127.0.0.1:<any>/...`
    /// redirects, used by CLI/IDE agents (Claude Code, Codex, Gemini CLI,
    /// Cursor, VS Code). Any program on that computer can claim such a port,
    /// so the consent page warns before you approve one.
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

/// Read-only access to the owner's agent instruction files (CLAUDE.md,
/// AGENTS.md, GEMINI.md, Cursor/Copilot rules, skills, memory...) through the
/// `agent_context` tool. Each agent has a profile saying which files it reads.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ContextConfig {
    pub enabled: bool,
    /// Bigger files are listed but not returned.
    pub max_file_bytes: u64,
    /// Profile used when the connected agent matches no profile.
    pub default_profile: String,
    /// Your profiles. A built-in profile with the same name is replaced;
    /// the other built-ins (claude, codex, gemini, cursor, copilot, windsurf,
    /// generic) stay available.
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

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

pub fn default_config_path() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("workbench-mcp/config.toml");
    }
    home_dir().join(".config/workbench-mcp/config.toml")
}

pub fn default_data_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(x).join("workbench-mcp");
    }
    home_dir().join(".local/share/workbench-mcp")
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
        cfg.server.data_dir = expand(&cfg.server.data_dir);
        for r in &mut cfg.workspace {
            r.path = expand(&r.path);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let u = url::Url::parse(&self.server.public_url).context("server.public_url")?;
        let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1"));
        if u.scheme() != "https" && !local {
            bail!("server.public_url must be https:// (Cloudflare Tunnel gives you TLS)");
        }
        if u.path() != "/" && !u.path().is_empty() {
            bail!(
                "server.public_url must be an origin without a path, e.g. https://mcp.example.com"
            );
        }
        if !self.server.bind.ip().is_loopback() && !self.server.allow_non_loopback {
            bail!(
                "server.bind {} is not loopback; cloudflared connects locally, so bind 127.0.0.1 \
                 (set allow_non_loopback = true only if you really mean it, e.g. inside Docker)",
                self.server.bind
            );
        }
        if self.workspace.is_empty() {
            bail!("at least one [[workspace]] root is required");
        }
        let mut names = std::collections::HashSet::new();
        for r in &self.workspace {
            if r.name.is_empty() || r.name.contains('/') || !names.insert(&r.name) {
                bail!("workspace names must be unique, non-empty and contain no '/'");
            }
            if !r.path.is_absolute() {
                bail!("workspace path {} must be absolute", r.path.display());
            }
            if r.path == Path::new("/") {
                bail!("refusing to expose / as a workspace root");
            }
        }
        let l = &self.limits;
        if l.max_output_chars < 1000 {
            bail!("limits.max_output_chars must be >= 1000");
        }
        if !(0..=19).contains(&l.command_nice) {
            bail!("limits.command_nice must be 0-19");
        }
        if l.max_concurrent_tools == 0 || l.max_inflight_requests == 0 || l.walk_budget_secs == 0 {
            bail!("limits.max_concurrent_tools, max_inflight_requests and walk_budget_secs must be > 0");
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
        for c in &self.commands {
            if c.program.is_empty() || c.program.contains('/') {
                bail!("command.program must be a bare name; use `path` for an absolute path");
            }
        }
        Ok(())
    }

    /// Issuer / public origin without trailing slash.
    pub fn public_origin(&self) -> String {
        self.server.public_url.trim_end_matches('/').to_string()
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.public_origin())
    }
}

/// A starter config written by `init`.
pub fn starter_config(public_url: &str, data_dir: &Path, roots: &[PathBuf]) -> String {
    let mut s = String::new();
    let _ = write!(s,
        "# workbench-mcp configuration. See config.example.toml for every option.\n\n\
         [server]\nbind = \"127.0.0.1:8787\"\npublic_url = \"{}\"\ndata_dir = \"{}\"\n\
         # read_only: list/read/search + read-only commands. read_write: also edit files and run all allowlisted commands.\n\
         mode = \"read_only\"\n\n",
        public_url,
        data_dir.display()
    );
    for (i, r) in roots.iter().enumerate() {
        let name = r
            .file_name()
            .map_or_else(|| format!("root{i}"), |n| n.to_string_lossy().to_string());
        let _ = writeln!(
            s,
            "[[workspace]]\nname = \"{}\"\npath = \"{}\"\n",
            name,
            r.display()
        );
    }
    s.push_str(DEFAULT_COMMANDS_TOML);
    s
}

pub const DEFAULT_COMMANDS_TOML: &str = r#"# ---- Command allowlist -------------------------------------------------
# Commands run WITHOUT a shell, with a clean environment, inside a workspace root.
# WARNING: build tools (cargo, npm, make, python...) execute project code. Only
# enable them for repos you trust, ideally with the server running as a
# dedicated user or in Docker (see README "Threat model").

[[command]]
program = "git"
read_only = true
subcommands = ["status", "diff", "log", "show", "blame", "ls-files", "rev-parse", "describe", "shortlog"]
deny_args = ["--output", "--ext-diff", "--textconv", "--exec", "--exec-path", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "-c", "-C", "--no-index"]

[[command]]
program = "git"
read_only = false
subcommands = ["add", "commit", "restore", "switch", "checkout", "stash", "branch", "mv", "rm"]
deny_args = ["--output", "--exec", "--exec-path", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "-c", "-C", "--no-verify", "-n"]

# [[command]]
# program = "cargo"
# subcommands = ["check", "build", "test", "clippy", "fmt", "tree", "metadata"]
# deny_args = ["--config", "-Z"]
# pass_env = ["RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN"]
# timeout_secs = 600
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_is_valid() {
        let mut cfg: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        for r in &mut cfg.workspace {
            r.path = expand(&r.path);
        }
        cfg.validate().unwrap();
        assert_eq!(cfg.commands.len(), 2);
    }

    #[test]
    fn rejects_unsafe_settings() {
        let base = |extra: &str| {
            format!("[server]\npublic_url='https://x.example'\ndata_dir='/tmp/d'\n{extra}\n[[workspace]]\nname='w'\npath='/tmp'\n")
        };
        let c: Config = toml::from_str(&base("bind='0.0.0.0:8787'")).unwrap();
        assert!(c.validate().is_err());
        let c: Config =
            toml::from_str(&base("").replace("https://x.example", "http://x.example")).unwrap();
        assert!(c.validate().is_err());
        let c: Config = toml::from_str(&base("").replace("path='/tmp'", "path='/'")).unwrap();
        assert!(c.validate().is_err());
    }
}
