use std::io::BufRead;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use workbench_mcp::admin::{mode_str, ConfigDoc, Removed};
use workbench_mcp::config::{self, CommandRule, Config, Mode};
use workbench_mcp::oauth::secrets::{self, AuthFile, Secrets};
use workbench_mcp::server::{self, AppState};
use workbench_mcp::ui;
use workbench_mcp::util;
use workbench_mcp::workspace::{Workspace, Workspaces};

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
        #[arg(long, default_value = "main")]
        workspace: String,
        /// Mode of the first workspace.
        #[arg(long, value_parser = parse_mode, default_value = "read_only")]
        mode: Mode,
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
    /// List, show, add, change or remove workspaces.
    Workspace {
        #[command(subcommand)]
        cmd: WorkspaceCmd,
    },
    /// Add, change or remove a workspace's projects.
    Project {
        #[command(subcommand)]
        cmd: ProjectCmd,
    },
    /// Allow or stop allowing a program, in one workspace or in all.
    Command {
        #[command(subcommand)]
        cmd: CommandCmd,
    },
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

fn parse_mode(s: &str) -> Result<Mode, String> {
    match s {
        "read_only" | "read-only" | "ro" => Ok(Mode::ReadOnly),
        "read_write" | "read-write" | "rw" => Ok(Mode::ReadWrite),
        _ => Err("read_only or read_write".into()),
    }
}

/// Changes are written to the config file, comments kept; a running server
/// picks them up by itself.
#[derive(Subcommand)]
enum WorkspaceCmd {
    /// Every workspace: mode, projects, programs.
    List,
    /// One workspace with each program's allowed subcommands.
    Show {
        name: String,
    },
    Add {
        name: String,
        #[arg(long, value_parser = parse_mode, default_value = "read_only")]
        mode: Mode,
        /// One line shown to agents.
        #[arg(long)]
        description: Option<String>,
        /// A folder to add as a project. Repeat for more.
        #[arg(long = "project", required = true)]
        projects: Vec<PathBuf>,
    },
    /// Change mode, description ("" clears it) or name.
    Set {
        name: String,
        #[arg(long, value_parser = parse_mode)]
        mode: Option<Mode>,
        #[arg(long)]
        description: Option<String>,
        /// New name. Connectors granted the old name must connect again.
        #[arg(long = "rename")]
        rename: Option<String>,
    },
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
enum ProjectCmd {
    Add {
        workspace: String,
        path: PathBuf,
        /// Default: the folder's name.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Change description ("" clears it) or name.
    Set {
        workspace: String,
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long = "rename")]
        rename: Option<String>,
    },
    Remove {
        workspace: String,
        name: String,
    },
}

#[derive(Subcommand)]
enum CommandCmd {
    /// Allow a program (replaces its rules at that level). Without
    /// --workspace it is allowed in every workspace.
    Add {
        program: String,
        #[arg(short, long)]
        workspace: Option<String>,
        /// Allowed first arguments (subcommands); none = any.
        #[arg(long = "sub", value_delimiter = ',')]
        subcommands: Vec<String>,
        /// Refused arguments, e.g. --config or -c.
        #[arg(long = "deny", value_delimiter = ',', allow_hyphen_values = true)]
        deny_args: Vec<String>,
        /// Short options that take a value, for reading bundles like -mfoo.
        #[arg(long = "value-flag", value_delimiter = ',', allow_hyphen_values = true)]
        value_flags: Vec<String>,
        /// Also runs in read_only workspaces.
        #[arg(long)]
        read_only: bool,
        #[arg(long = "timeout")]
        timeout_secs: Option<u64>,
        /// KEY=VALUE set for the program. Repeat for more.
        #[arg(long)]
        env: Vec<String>,
        /// Variables passed through from the server's environment.
        #[arg(long = "pass-env", value_delimiter = ',')]
        pass_env: Vec<String>,
        /// Absolute path of the executable (default: found on PATH).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Stop allowing a program in a workspace (or remove its shared rules).
    Remove {
        program: String,
        #[arg(short, long)]
        workspace: Option<String>,
    },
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
    ui::init_logging();
    let cli = Cli::parse();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(config::default_config_path);

    match cli.cmd {
        Cmd::Init {
            public_url,
            workspace,
            mode,
            project,
            login,
        } => init(&config_path, public_url, &workspace, mode, project, &login),
        Cmd::Workspace { cmd } => workspace_cmd(&config_path, cmd),
        Cmd::Project { cmd } => project_cmd(&config_path, cmd),
        Cmd::Command { cmd } => command_cmd(&config_path, cmd),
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
            ui::ok(&format!("config OK: {}", config_path.display()));
            println!(
                "{} {}",
                ui::dim("Connector URL"),
                ui::bold(&app.cfg.resource_url())
            );
            println!(
                "{} {}",
                ui::dim("TOTP         "),
                if totp { "on" } else { "off" }
            );
            if app.is_disabled() {
                ui::note("LOCKED: every request is refused until `workbench-mcp unlock`");
            }
            println!();
            for w in app.workspaces.all().iter() {
                print_workspace(w, false);
            }
            print!("{}", ui::dim(&app.cfg.limits.summary()));
            Ok(())
        }
        Cmd::Connectors { cmd } => {
            let cfg = Config::load(&config_path)?;
            connectors_cmd(&cfg.server.data_dir, cmd)
        }
        Cmd::Lock => {
            let cfg = Config::load(&config_path)?;
            util::write_private_atomic(&server::disable_file(&cfg.server.data_dir), b"1")?;
            ui::note("locked: requests are refused and running commands stop, until `workbench-mcp unlock`");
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
            ui::ok("unlocked");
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
                ui::ok("every connector is signed out and must connect again");
            } else {
                for id in &ids {
                    if store.revoke_client(id) {
                        ui::ok(&format!("signed out {id}"));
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
            ui::ok(&format!("cleared {n} book(s)"));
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
    config_path: &Path,
    public_url: Option<String>,
    workspace: &str,
    mode: Mode,
    projects: Vec<PathBuf>,
    login: &LoginArgs,
) -> Result<()> {
    if !config_path.exists() {
        let Some(url) = public_url else {
            bail!("no config yet: pass --public-url https://workbench.your-domain.com and --project /path/to/code");
        };
        if projects.is_empty() {
            bail!("pass at least one --project /path/to/code");
        }
        let mut doc = ConfigDoc::create(config_path, &url, &config::default_data_dir());
        doc.add_workspace(workspace, Some(mode), None, &projects)?;
        doc.save()?;
        ui::ok(&format!("wrote {}", config_path.display()));
    } else if public_url.is_some() || !projects.is_empty() {
        ui::note(&format!(
            "{} exists; --public-url/--project ignored (see `workbench-mcp workspace --help`)",
            config_path.display()
        ));
    }
    let cfg = Config::load(config_path)?;
    if server::auth_file(&cfg.server.data_dir).exists() {
        println!("Already set up. `workbench-mcp passwd` sets a new password.");
    } else {
        set_login(&cfg, login)?;
    }
    println!(
        "\nNext: `workbench-mcp check`, then `workbench-mcp serve`.\nConnector URL: {}",
        ui::bold(&cfg.resource_url())
    );
    Ok(())
}

/// A workspace as a short block; `full` lists each program's subcommands.
fn print_workspace(w: &Workspace, full: bool) {
    let mode = mode_str(w.mode);
    let mode = if w.writable() {
        ui::green(mode)
    } else {
        ui::cyan(mode)
    };
    let desc = w
        .description
        .as_deref()
        .map(|d| format!("  {d}"))
        .unwrap_or_default();
    println!("{}  {mode}{}", ui::bold(&w.name), ui::dim(&desc));
    let width = w.projects.iter().map(|p| p.name.len()).max().unwrap_or(0) + 1;
    for p in &w.projects {
        let desc = p
            .description
            .as_deref()
            .map(|d| format!("  {d}"))
            .unwrap_or_default();
        println!(
            "  {:<width$}  {:<9} {}{}",
            format!("@{}", p.name),
            p.kind,
            ui::dim(&p.path.display().to_string()),
            desc,
            width = width
        );
    }
    if full {
        print!("{}", w.policy.describe(w.mode));
    } else {
        println!(
            "  {} {}",
            ui::dim("run:"),
            w.policy.summary_programs(w.mode)
        );
    }
    println!();
}

fn saved(doc: &ConfigDoc, what: &str) -> Result<()> {
    doc.save()?;
    ui::ok(what);
    Ok(())
}

fn workspace_cmd(path: &Path, cmd: WorkspaceCmd) -> Result<()> {
    match cmd {
        WorkspaceCmd::List | WorkspaceCmd::Show { .. } => {
            let cfg = Config::load(path)?;
            let all = Workspaces::new(&cfg, None)?.all();
            match cmd {
                WorkspaceCmd::Show { name } => {
                    let w = all.iter().find(|w| w.name == name).with_context(|| {
                        format!("no workspace '{name}'; see `workbench-mcp workspace list`")
                    })?;
                    print_workspace(w, true);
                }
                _ => all.iter().for_each(|w| print_workspace(w, false)),
            }
            Ok(())
        }
        WorkspaceCmd::Add {
            name,
            mode,
            description,
            projects,
        } => {
            let mut doc = ConfigDoc::open(path)?;
            doc.add_workspace(&name, Some(mode), description.as_deref(), &projects)?;
            saved(
                &doc,
                &format!("added workspace '{name}'; tick it when you approve a connector"),
            )
        }
        WorkspaceCmd::Set {
            name,
            mode,
            description,
            rename,
        } => {
            let mut doc = ConfigDoc::open(path)?;
            doc.set_workspace(&name, rename.as_deref(), mode, description.as_deref())?;
            saved(&doc, &format!("updated workspace '{name}'"))?;
            if let Some(n) = rename.filter(|n| *n != name) {
                ui::note(&format!(
                    "connectors granted '{name}' must connect again to use '{n}'"
                ));
            }
            Ok(())
        }
        WorkspaceCmd::Remove { name } => {
            let mut doc = ConfigDoc::open(path)?;
            doc.remove_workspace(&name)?;
            saved(&doc, &format!("removed workspace '{name}'"))
        }
    }
}

fn project_cmd(path: &Path, cmd: ProjectCmd) -> Result<()> {
    let mut doc = ConfigDoc::open(path)?;
    let msg = match cmd {
        ProjectCmd::Add {
            workspace,
            path,
            name,
            description,
        } => {
            let n = doc.add_project(&workspace, &path, name.as_deref(), description.as_deref())?;
            format!("added @{n} to '{workspace}'")
        }
        ProjectCmd::Set {
            workspace,
            name,
            description,
            rename,
        } => {
            doc.set_project(&workspace, &name, rename.as_deref(), description.as_deref())?;
            format!("updated @{name} in '{workspace}'")
        }
        ProjectCmd::Remove { workspace, name } => {
            doc.remove_project(&workspace, &name)?;
            format!("removed @{name} from '{workspace}'")
        }
    };
    saved(&doc, &msg)
}

fn command_cmd(path: &Path, cmd: CommandCmd) -> Result<()> {
    let mut doc = ConfigDoc::open(path)?;
    let msg = match cmd {
        CommandCmd::Add {
            program,
            workspace,
            subcommands,
            deny_args,
            value_flags,
            read_only,
            timeout_secs,
            env,
            pass_env,
            path,
        } => {
            let env = env
                .iter()
                .map(|kv| {
                    kv.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .with_context(|| format!("--env {kv}: use KEY=VALUE"))
                })
                .collect::<Result<_>>()?;
            let rule = CommandRule {
                program: program.clone(),
                path,
                subcommands,
                deny_args,
                value_flags,
                read_only,
                timeout_secs,
                env,
                pass_env,
            };
            doc.add_command(workspace.as_deref(), &rule)?;
            match workspace {
                Some(w) => format!("{program} allowed in '{w}'"),
                None => format!("{program} allowed in every workspace"),
            }
        }
        CommandCmd::Remove { program, workspace } => {
            let how = doc.remove_command(workspace.as_deref(), &program)?;
            let w = workspace.as_deref().unwrap_or("every workspace");
            match how {
                Removed::Rules => format!("removed the rules for {program} in {w}"),
                Removed::Excluded | Removed::RulesAndExcluded => {
                    format!("{program} no longer allowed in '{w}' (excluded from inherited rules)")
                }
            }
        }
    };
    saved(&doc, &msg)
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
    ui::ok(&format!("wrote {} (mode 600)", auth.display()));
    if let Some(s) = totp_secret {
        println!(
            "\n{}",
            ui::bold(
                "Add this to your authenticator app (Google Authenticator, Aegis, 1Password…):"
            )
        );
        println!("  secret: {s}");
        println!("  url:    {}", secrets::otpauth_url(&s, "owner"));
        println!("Keep it private. `workbench-mcp passwd` makes a new one.");
    }
    Ok(())
}
