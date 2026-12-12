use std::io::BufRead;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use workbench_mcp::config::{self, Config};
use workbench_mcp::oauth::secrets::{self, AuthFile, Secrets};
use workbench_mcp::server::{self, AppState};
use workbench_mcp::util;

#[derive(Parser)]
#[command(
    name = "workbench-mcp",
    version,
    about = "Secure remote MCP server for working on code on your own machine"
)]
struct Cli {
    /// Config file (default: ~/.config/workbench-mcp/config.toml)
    #[arg(short, long, global = true, env = "WORKBENCH_MCP_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create config (if missing) and the owner password / TOTP secret.
    Init {
        /// Public HTTPS origin served by Cloudflare Tunnel, e.g. https://mcp.example.com
        #[arg(long)]
        public_url: Option<String>,
        /// Workspace root(s) to expose. Repeatable.
        #[arg(long)]
        workspace: Vec<PathBuf>,
        /// Skip TOTP (password only). Not recommended.
        #[arg(long)]
        no_totp: bool,
        /// Read the password from stdin instead of prompting.
        #[arg(long)]
        password_stdin: bool,
        /// Replace existing auth.toml (also revokes nothing by itself).
        #[arg(long)]
        force: bool,
    },
    /// Run the server.
    Serve,
    /// Validate the config and print the effective settings.
    Check,
    /// Revoke every access/refresh token (works while the server runs).
    RevokeAll,
    /// Kill switch: refuse all requests until `enable`.
    Disable,
    /// Turn the kill switch off.
    Enable,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "workbench_mcp=info".into()),
        )
        .with_target(false)
        .init();
    let cli = Cli::parse();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(config::default_config_path);

    match cli.cmd {
        Cmd::Init {
            public_url,
            workspace,
            no_totp,
            password_stdin,
            force,
        } => init(
            &config_path,
            public_url,
            workspace,
            no_totp,
            password_stdin,
            force,
        ),
        Cmd::Serve => {
            let cfg = Config::load(&config_path)?;
            let secrets = Secrets::load(&server::auth_file(&cfg.server.data_dir))?;
            let app = AppState::new(cfg, secrets, Some(&config_path), true)?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(server::serve(app))
        }
        Cmd::Check => {
            let cfg = Config::load(&config_path)?;
            let secrets = Secrets::load(&server::auth_file(&cfg.server.data_dir))?;
            let totp = secrets.totp_enabled();
            let app = AppState::new(cfg, secrets, Some(&config_path), false)?;
            println!("config OK: {}", config_path.display());
            println!("MCP URL for Claude: {}", app.cfg.resource_url());
            println!("TOTP: {}", if totp { "on" } else { "off" });
            print!("{}", workbench_mcp::tools::server_info(&app));
            Ok(())
        }
        Cmd::RevokeAll => {
            let cfg = Config::load(&config_path)?;
            let dd = &cfg.server.data_dir;
            util::write_private_atomic(&server::revoke_file(dd), b"1")?;
            // Also clear the persisted state directly, for when the server is stopped.
            let store =
                workbench_mcp::oauth::store::Store::open(Some(dd.join("state.json")), 1, 1, 1000)?;
            store.revoke_all();
            println!("All tokens revoked. Claude will ask you to reconnect.");
            Ok(())
        }
        Cmd::Disable => {
            let cfg = Config::load(&config_path)?;
            util::write_private_atomic(&server::disable_file(&cfg.server.data_dir), b"1")?;
            println!("Kill switch ON: every request is refused until `workbench-mcp enable`.");
            Ok(())
        }
        Cmd::Enable => {
            let cfg = Config::load(&config_path)?;
            let f = server::disable_file(&cfg.server.data_dir);
            if f.exists() {
                std::fs::remove_file(f)?;
            }
            println!("Kill switch OFF.");
            Ok(())
        }
    }
}

fn read_password(from_stdin: bool) -> Result<String> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\n', '\r']).to_string());
    }
    let a = rpassword::prompt_password("Owner password (min 12 chars): ")?;
    let b = rpassword::prompt_password("Repeat: ")?;
    if a != b {
        bail!("passwords do not match");
    }
    Ok(a)
}

fn init(
    config_path: &PathBuf,
    public_url: Option<String>,
    workspace: Vec<PathBuf>,
    no_totp: bool,
    password_stdin: bool,
    force: bool,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !config_path.exists() {
        let Some(url) = public_url else {
            bail!("no config yet: pass --public-url https://mcp.your-domain and --workspace /path/to/code");
        };
        if workspace.is_empty() {
            bail!("pass at least one --workspace /path/to/code");
        }
        let roots: Vec<PathBuf> = workspace
            .iter()
            .map(|w| {
                std::fs::canonicalize(config::expand(w)).with_context(|| format!("{}", w.display()))
            })
            .collect::<Result<_>>()?;
        let dd = config::default_data_dir();
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(config_path, config::starter_config(&url, &dd, &roots))?;
        std::fs::set_permissions(config_path, std::fs::Permissions::from_mode(0o600))?;
        println!("wrote {}", config_path.display());
    }
    let cfg = Config::load(config_path)?;
    let dd = &cfg.server.data_dir;
    std::fs::create_dir_all(dd)?;
    std::fs::set_permissions(dd, std::fs::Permissions::from_mode(0o700))?;
    let auth = server::auth_file(dd);
    if auth.exists() && !force {
        println!("{} already exists (use --force to replace)", auth.display());
        return Ok(());
    }
    let pw = read_password(password_stdin)?;
    if pw.chars().count() < 12 {
        bail!("password must be at least 12 characters");
    }
    let totp_secret = if no_totp {
        None
    } else {
        Some(secrets::base32_encode(&util::random_bytes(20)))
    };
    let file = AuthFile {
        password_hash: secrets::hash_password(&pw)?,
        totp_secret: totp_secret.clone(),
    };
    util::write_private_atomic(&auth, toml::to_string(&file)?.as_bytes())?;
    println!("wrote {} (mode 600)", auth.display());
    if let Some(s) = totp_secret {
        println!("\nAdd this to your authenticator app (Google Authenticator, Aegis, 1Password…):");
        println!("  secret: {s}");
        println!("  url:    {}", secrets::otpauth_url(&s, "owner"));
        println!("Keep it private. Run `init --force` to rotate.");
    }
    println!("\nNext: `workbench-mcp check`, then `workbench-mcp serve`.");
    println!("Claude connector URL: {}", cfg.resource_url());
    Ok(())
}
