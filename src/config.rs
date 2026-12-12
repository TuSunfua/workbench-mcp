//! Configuration file (TOML). Nothing secret lives here: the owner password hash
//! and TOTP secret are in `auth.toml` inside `data_dir` (mode 0600).

use std::collections::BTreeMap;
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
    ]
    .iter()
    .map(|s| s.to_string())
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
    /// Exact redirect URIs a dynamically registered client may use.
    pub allowed_redirect_uris: Vec<String>,
    /// Also allow `http://localhost:<any>/callback` and `http://127.0.0.1:<any>/callback`
    /// (Claude Code). Off by default: any local process can claim a loopback port.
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
            allow_loopback_redirects: false,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            max_clients: 20,
            registrations_per_hour: 20,
            max_login_failures: 5,
        }
    }
}

fn default_bind() -> SocketAddr {
    "127.0.0.1:8787".parse().unwrap()
}
fn default_mode() -> Mode {
    Mode::ReadOnly
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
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
        let local = matches!(u.host_str(), Some("localhost") | Some("127.0.0.1"));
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
        if self.limits.max_output_chars < 1000 {
            bail!("limits.max_output_chars must be >= 1000");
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
    s.push_str(&format!(
        "# workbench-mcp configuration. See config.example.toml for every option.\n\n\
         [server]\nbind = \"127.0.0.1:8787\"\npublic_url = \"{}\"\ndata_dir = \"{}\"\n\
         # read_only: list/read/search + read-only commands. read_write: also edit files and run all allowlisted commands.\n\
         mode = \"read_only\"\n\n",
        public_url,
        data_dir.display()
    ));
    for (i, r) in roots.iter().enumerate() {
        let name = r
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("root{i}"));
        s.push_str(&format!(
            "[[workspace]]\nname = \"{}\"\npath = \"{}\"\n\n",
            name,
            r.display()
        ));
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
deny_args = ["--output", "--exec", "--exec-path", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "-c", "-C", "--no-verify"]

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
