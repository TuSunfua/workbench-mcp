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
    about = "Secure remote MCP server that lets AI agents work on code on your own machine"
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
    /// First setup: write the config and set the owner password (+ TOTP).
    Init {
        /// Public HTTPS URL served by Cloudflare Tunnel, e.g. https://workbench.example.com
        #[arg(long)]
        public_url: Option<String>,
        /// Name of the first workspace.
        #[arg(long, default_value = "default")]
        workspace: String,
        /// A folder agents may work in (a project). Repeat for more.
        #[arg(long)]
        project: Vec<PathBuf>,
        #[command(flatten)]
        login: LoginArgs,
    },
    /// Run the server (in the foreground; see docs/installation.md to run it as a service).
    Serve,
    /// Check the config and print the connector URL, workspaces, commands and limits.
    Check,
    /// Set a new owner password and a new TOTP secret.
    Passwd {
        #[command(flatten)]
        login: LoginArgs,
    },
    /// List connected agents, or sign them out.
    Connectors {
        #[command(subcommand)]
        cmd: ConnectorsCmd,
    },
    /// Kill switch: refuse every request and stop running commands.
    Lock,
    /// Turn the kill switch off.
    Unlock,
    /// List, show or clear what agents remember about past sessions.
    Memory {
        #[command(subcommand)]
        cmd: MemoryCmd,
    },
}

#[derive(clap::Args)]
struct LoginArgs {
    /// Password only, no TOTP code. Not recommended.
    #[arg(long)]
    no_totp: bool,
    /// Read the password from stdin instead of prompting.
    #[arg(long)]
    password_stdin: bool,
}

#[derive(Subcommand)]
enum ConnectorsCmd {
    /// One line per connector: id, name, granted workspaces.
    List,
    /// Sign out connectors by id (they must connect again), or all with --all.
    Revoke {
        /// Connector ids from `connectors list`.
        ids: Vec<String>,
        /// Sign out every connector.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum MemoryCmd {
    /// One line per connected client (book).
    List,
    /// Every session in one book.
    Show { book: String },
    /// Delete one book, or every book with --all.
    Clear {
        book: Option<String>,
        #[arg(long)]
        all: bool,
    },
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
            project,
            login,
        } => init(&config_path, public_url, &workspace, project, &login),
        Cmd::Passwd { login } => {
            let cfg = Config::load(&config_path)?;
            set_login(&cfg, &login)?;
            println!("A running server uses it at the next login. Agents already connected stay signed in; `workbench-mcp connectors revoke --all` signs them out.");
            Ok(())
        }
        Cmd::Serve => {
            let cfg = Config::load(&config_path)?;
            let secrets = Secrets::load(&server::auth_file(&cfg.server.data_dir))?;
            let app = AppState::new(cfg, secrets, Some(&config_path), true)?;
            // The server is I/O bound and file tools run on the blocking pool
            // (bounded by limits.max_concurrent_tools), so a few workers do.
            let lim = &app.cfg.limits;
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(lim.runtime_threads)
                .max_blocking_threads(lim.max_concurrent_tools + 16)
                .thread_keep_alive(std::time::Duration::from_secs(30))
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
            println!("Connector URL: {}", app.cfg.resource_url());
            println!("TOTP: {}", if totp { "on" } else { "off" });
            if app.is_disabled() {
                println!("LOCKED: every request is refused until `workbench-mcp unlock`");
            }
            let names: Vec<String> = app
                .workspaces
                .all()
                .iter()
                .map(|w| w.name.clone())
                .collect();
            if let Some(view) = app.workspaces.view(&names) {
                print!("{}", workbench_mcp::tools::server_info(&app, &view));
            }
            Ok(())
        }
        Cmd::Connectors { cmd } => {
            let cfg = Config::load(&config_path)?;
            connectors_cmd(&cfg.server.data_dir, cmd)
        }
        Cmd::Lock => {
            let cfg = Config::load(&config_path)?;
            util::write_private_atomic(&server::disable_file(&cfg.server.data_dir), b"1")?;
            println!("Locked: requests are refused and running commands stop, until `workbench-mcp unlock`.");
            Ok(())
        }
        Cmd::Memory { cmd } => {
            let cfg = Config::load(&config_path)?;
            memory_cmd(&cfg.server.data_dir.join("memory"), cmd)
        }
        Cmd::Unlock => {
            let cfg = Config::load(&config_path)?;
            let f = server::disable_file(&cfg.server.data_dir);
            if f.exists() {
                std::fs::remove_file(f)?;
            }
            println!("Unlocked.");
            Ok(())
        }
    }
}

fn connectors_cmd(dd: &std::path::Path, cmd: ConnectorsCmd) -> Result<()> {
    use workbench_mcp::oauth::store::Store;
    let store = Store::open(Some(dd.join("state.json")), 1, 1, 1000)?;
    match cmd {
        ConnectorsCmd::List => {
            let list = store.connectors();
            if list.is_empty() {
                println!("No connectors.");
            }
            for c in list {
                println!(
                    "{}  {:<28}  added {} UTC, {} live connection(s), workspaces: {}",
                    c.client.client_id,
                    c.client.client_name.as_deref().unwrap_or("(unnamed)"),
                    workbench_mcp::memory::fmt_time(c.client.created_at),
                    c.connections,
                    if c.workspaces.is_empty() {
                        "none (connect again)".into()
                    } else {
                        c.workspaces.join(", ")
                    }
                );
            }
            Ok(())
        }
        ConnectorsCmd::Revoke { ids, all } => {
            if all == !ids.is_empty() {
                bail!("give connector ids (see `workbench-mcp connectors list`) or --all");
            }
            // The running server applies the REVOKE file at its next request;
            // also update state.json here for when it is stopped.
            let lines = if all {
                "all".to_string()
            } else {
                ids.join("\n")
            };
            util::write_private_atomic(&server::revoke_file(dd), lines.as_bytes())?;
            if all {
                store.revoke_all();
                println!("Every connector is signed out and must connect again.");
            } else {
                for id in &ids {
                    if store.revoke_client(id) {
                        println!("Signed out {id}.");
                    } else {
                        println!("No connector {id}; see `workbench-mcp connectors list`.");
                    }
                }
            }
            Ok(())
        }
    }
}

fn memory_cmd(dir: &std::path::Path, cmd: MemoryCmd) -> Result<()> {
    use workbench_mcp::memory::{detail, fmt_time, MemoryStore};
    let books = MemoryStore::list_books(dir);
    let valid = |b: &str| b.len() == 16 && b.chars().all(|c| c.is_ascii_hexdigit());
    match cmd {
        MemoryCmd::List => {
            if books.is_empty() {
                println!("No session memory stored.");
            }
            for (id, b) in &books {
                let last = b.sessions.iter().map(|s| s.updated).max().unwrap_or(0);
                println!(
                    "{id}  {:<30}  {} session(s), last {} UTC  [{}]",
                    b.label,
                    b.sessions.len(),
                    fmt_time(last),
                    b.key.split(':').next().unwrap_or("")
                );
            }
            Ok(())
        }
        MemoryCmd::Show { book } => {
            let Some((_, b)) = books.iter().find(|(id, _)| *id == book) else {
                bail!("no book {book}; see `workbench-mcp memory list`");
            };
            println!("{} ({} sessions)\n", b.label, b.sessions.len());
            let mut s = b.sessions.clone();
            s.sort_by_key(|s| std::cmp::Reverse(s.updated));
            for x in &s {
                println!("{}", detail(x));
            }
            Ok(())
        }
        MemoryCmd::Clear { book, all } => {
            let targets: Vec<String> = match (book, all) {
                (_, true) => books.iter().map(|(id, _)| id.clone()).collect(),
                (Some(b), false) if valid(&b) => vec![b],
                (Some(b), false) => {
                    bail!("'{b}' is not a book id; see `workbench-mcp memory list`")
                }
                (None, false) => bail!("give a book id or --all"),
            };
            let mut n = 0;
            for id in targets {
                let p = dir.join(format!("{id}.json"));
                if p.exists() {
                    std::fs::remove_file(&p)?;
                    n += 1;
                }
            }
            println!("Cleared {n} book(s).");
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
    workspace: &str,
    projects: Vec<PathBuf>,
    login: &LoginArgs,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !config_path.exists() {
        let Some(url) = public_url else {
            bail!("no config yet: pass --public-url https://workbench.your-domain.com and --project /path/to/code");
        };
        if projects.is_empty() {
            bail!("pass at least one --project /path/to/code");
        }
        let projects: Vec<PathBuf> = projects
            .iter()
            .map(|w| {
                std::fs::canonicalize(config::expand(w)).with_context(|| format!("{}", w.display()))
            })
            .collect::<Result<_>>()?;
        let dd = config::default_data_dir();
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = config::starter_config(&url, &dd, workspace, &projects);
        std::fs::write(config_path, text)?;
        std::fs::set_permissions(config_path, std::fs::Permissions::from_mode(0o600))?;
        println!("wrote {}", config_path.display());
    } else if public_url.is_some() || !projects.is_empty() {
        println!(
            "{} exists; --public-url/--project ignored (edit the file instead)",
            config_path.display()
        );
    }
    let cfg = Config::load(config_path)?;
    if server::auth_file(&cfg.server.data_dir).exists() {
        println!("Already set up. `workbench-mcp passwd` sets a new password.");
    } else {
        set_login(&cfg, login)?;
    }
    println!("\nNext: `workbench-mcp check`, then `workbench-mcp serve`.");
    println!("Connector URL: {}", cfg.resource_url());
    Ok(())
}

/// Ask for the owner password, make a TOTP secret and write auth.toml.
fn set_login(cfg: &Config, login: &LoginArgs) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dd = &cfg.server.data_dir;
    std::fs::create_dir_all(dd)?;
    std::fs::set_permissions(dd, std::fs::Permissions::from_mode(0o700))?;
    let pw = read_password(login.password_stdin)?;
    if pw.chars().count() < 12 {
        bail!("password must be at least 12 characters");
    }
    let totp_secret = (!login.no_totp).then(|| secrets::base32_encode(&util::random_bytes(20)));
    let file = AuthFile {
        password_hash: secrets::hash_password(&pw)?,
        totp_secret: totp_secret.clone(),
    };
    let auth = server::auth_file(dd);
    util::write_private_atomic(&auth, toml::to_string(&file)?.as_bytes())?;
    println!("wrote {} (mode 600)", auth.display());
    if let Some(s) = totp_secret {
        println!("\nAdd this to your authenticator app (Google Authenticator, Aegis, 1Password…):");
        println!("  secret: {s}");
        println!("  url:    {}", secrets::otpauth_url(&s, "owner"));
        println!("Keep it private. `workbench-mcp passwd` makes a new one.");
    }
    Ok(())
}
