use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::audit::Audit;
use crate::config::Config;
use crate::oauth::secrets::Secrets;
use crate::oauth::store::Store;
use crate::ratelimit::Window;
use crate::tools::exec::Jobs;
use crate::workspace::Workspaces;

/// How long a request waits for a free slot before it gets 503.
const REQUEST_QUEUE_WAIT: Duration = Duration::from_secs(10);

pub struct AppState {
    pub cfg: Arc<Config>,
    pub workspaces: Workspaces,
    pub store: Store,
    /// Owner login, reloaded when `workbench-mcp passwd` rewrites auth.toml.
    secrets: std::sync::Mutex<(Arc<Secrets>, Option<std::time::SystemTime>)>,
    auth_path: Option<PathBuf>,
    pub audit: Audit,
    pub tool_rate: Window,
    pub login_failures: Window,
    pub registrations: Window,
    pub token_rate: Window,
    pub jobs: Jobs,
    /// Command slots; a running job holds one.
    pub cmd_sem: Arc<Semaphore>,
    /// Bounds file tools on the blocking pool (they wait for a permit).
    pub tool_sem: Semaphore,
    /// Bounds HTTP requests in flight (excess gets 503).
    req_sem: Semaphore,
    /// Process groups of running commands, killed on shutdown.
    pub procs: crate::tools::exec::ProcRegistry,
    /// MCP `clientInfo.name` per OAuth client, for picking a context profile.
    pub client_info: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// Session notes per client (`session_memory`).
    pub memory: crate::memory::MemoryStore,
    /// MCP session id -> its client and picked workspace.
    pub mcp_sessions: std::sync::Mutex<std::collections::HashMap<String, crate::mcp::McpSession>>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    disable_file: PathBuf,
    control_file: PathBuf,
}

pub type App = Arc<AppState>;

pub fn auth_file(data_dir: &Path) -> PathBuf {
    data_dir.join("auth.toml")
}
pub fn disable_file(data_dir: &Path) -> PathBuf {
    data_dir.join("DISABLED")
}
pub fn control_file(data_dir: &Path) -> PathBuf {
    data_dir.join("CONNECTORS")
}

impl AppState {
    /// The owner's login, re-read if auth.toml changed (a new password takes
    /// effect without a restart; an invalid file keeps the old login).
    pub fn secrets(&self) -> Arc<Secrets> {
        let mut g = crate::util::lock(&self.secrets);
        if let Some(p) = &self.auth_path {
            let m = crate::util::mtime(p);
            if m.is_some() && m != g.1 {
                match Secrets::load(p) {
                    Ok(s) => {
                        *g = (Arc::new(s), m);
                        tracing::info!("owner login reloaded from {}", p.display());
                    }
                    Err(e) => {
                        tracing::warn!("{} is invalid, keeping the old login: {e}", p.display())
                    }
                }
            }
        }
        Arc::clone(&g.0)
    }

    /// Is the owner's kill switch (`workbench-mcp lock`) on?
    pub fn is_disabled(&self) -> bool {
        self.disable_file.exists()
    }

    pub fn new(
        mut cfg: Config,
        secrets: Secrets,
        config_path: Option<&Path>,
        persist: bool,
    ) -> anyhow::Result<App> {
        cfg.limits.resolve(crate::config::Machine::detect());
        let dd = cfg.server.data_dir.clone();
        let workspaces = Workspaces::new(
            &cfg,
            config_path,
            persist.then(|| dd.join("projects.json")).as_deref(),
        )?;
        let o = &cfg.oauth;
        let store = Store::open(
            persist.then(|| dd.join("state.json")),
            o.access_token_ttl_secs,
            o.refresh_token_ttl_secs,
            o.max_clients,
        )?;
        let public = url::Url::parse(&cfg.server.public_url)?;
        let mut allowed_hosts = vec![];
        if let Some(h) = public.host_str() {
            allowed_hosts.push(match public.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            });
        }
        let port = cfg.server.bind.port();
        allowed_hosts.push(format!("127.0.0.1:{port}"));
        allowed_hosts.push(format!("localhost:{port}"));
        allowed_hosts.push(format!("[::1]:{port}"));
        let mut allowed_origins = vec![cfg.public_origin()];
        allowed_origins.extend(cfg.server.allowed_origins.iter().cloned());
        let auth_path = persist.then(|| auth_file(&dd));
        let auth_mtime = auth_path.as_deref().and_then(crate::util::mtime);
        let lim = &cfg.limits;
        Ok(Arc::new(AppState {
            workspaces,
            store,
            secrets: std::sync::Mutex::new((Arc::new(secrets), auth_mtime)),
            auth_path,
            audit: Audit::new(dd.join("audit.log")),
            tool_rate: Window::new(
                match lim.tool_calls_per_minute {
                    0 => u32::MAX,
                    n => n,
                },
                Duration::from_secs(60),
            ),
            login_failures: Window::new(o.max_login_failures, Duration::from_secs(900)),
            registrations: Window::new(o.registrations_per_hour, Duration::from_secs(3600)),
            token_rate: Window::new(120, Duration::from_secs(60)),
            jobs: Jobs::new(lim.output_store_entries, lim.output_store_bytes),
            cmd_sem: Arc::new(Semaphore::new(lim.max_concurrent_commands)),
            tool_sem: Semaphore::new(lim.max_concurrent_tools),
            req_sem: Semaphore::new(lim.max_inflight_requests),
            procs: crate::tools::exec::ProcRegistry::default(),
            client_info: Default::default(),
            memory: crate::memory::MemoryStore::new(
                persist.then_some(dd.as_path()),
                cfg.memory.clone(),
            )?,
            mcp_sessions: Default::default(),
            allowed_hosts,
            allowed_origins,
            disable_file: disable_file(&dd),
            control_file: control_file(&dd),
            cfg: Arc::new(cfg),
        }))
    }
}

pub fn router(app: App) -> Router {
    let body_limit = app.cfg.limits.request_body_bytes;
    Router::new()
        .route(
            "/mcp",
            post(crate::mcp::handle)
                .get(method_not_allowed)
                .delete(crate::mcp::end_session),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(crate::oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::oauth::as_metadata),
        )
        .route("/register", post(crate::oauth::register))
        .route(
            "/authorize",
            get(crate::oauth::authorize_get).post(crate::oauth::authorize_post),
        )
        .route("/token", post(crate::oauth::token))
        .route("/", get(home))
        .route("/healthz", get(|| async { "ok" }))
        .route("/icon.png", get(|| async { png(ICON) }))
        .route("/favicon.ico", get(|| async { png(ICON) }))
        .route("/favicon.png", get(|| async { png(ICON) }))
        .route("/apple-touch-icon.png", get(|| async { png(TOUCH_ICON) }))
        .route("/logo.png", get(|| async { png(LOGO) }))
        .layer(middleware::from_fn_with_state(app.clone(), guard_layer))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(app)
}

pub const ICON: &[u8] = include_bytes!("../assets/icon.png");
const TOUCH_ICON: &[u8] = include_bytes!("../assets/apple-touch-icon.png");

/// The root page: what this server is, and its icons for whoever looks
/// for them there. Nothing about workspaces or the machine.
async fn home(State(app): State<App>) -> axum::response::Html<String> {
    axum::response::Html(crate::oauth::page(
        "MCP server",
        &format!(
            "<p>Add <code>{}/mcp</code> as a custom connector in your agent. \
             You approve it here with the owner password.</p>",
            crate::util::html_escape(&app.cfg.public_origin())
        ),
    ))
}
const LOGO: &[u8] = include_bytes!("../assets/logo.png");

fn png(bytes: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
        .into_response()
}

async fn method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "this server answers MCP over POST only",
    )
        .into_response()
}

/// Host/Origin checks (DNS-rebinding defence), kill switch, revocation trigger
/// and security headers on every response.
async fn guard_layer(State(app): State<App>, req: Request<Body>, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_ascii_lowercase);
    let host_ok = match &host {
        Some(h) => app.allowed_hosts.iter().any(|a| a == h),
        None => req.uri().host().is_some(),
    };
    if !host_ok {
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response();
    }
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
    {
        // "null" is a sandboxed/opaque origin: never trusted, even if listed.
        if origin == "null" || !app.allowed_origins.iter().any(|a| a == origin) {
            return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
        }
    }
    let path = req.uri().path().to_string();
    if path != "/healthz" && app.is_disabled() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "3600")],
            axum::Json(json!({"error": "server disabled by owner (kill switch)"})),
        )
            .into_response();
    }
    if app.control_file.exists() {
        apply_connector_changes(&app);
    }
    // A short burst queues for a moment; only a sustained flood gets 503.
    let Ok(Ok(_permit)) = tokio::time::timeout(REQUEST_QUEUE_WAIT, app.req_sem.acquire()).await
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "server busy",
        )
            .into_response();
    };
    let deadline = Duration::from_secs(app.cfg.limits.max_command_timeout_secs + 60);
    let mut resp = match tokio::time::timeout(deadline, next.run(req)).await {
        Ok(r) => r,
        Err(_) => (StatusCode::GATEWAY_TIMEOUT, "request timed out").into_response(),
    };
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    resp
}

/// Queue a connector change for the running server, one line each:
/// `revoke <id>`, `revoke all`, or `grant <id> <key>...` (the full list).
/// The server applies the file at its next request and removes it; the
/// CLI also changes `state.json` itself for when no server runs.
pub fn queue_connector_change(data_dir: &Path, line: &str) -> anyhow::Result<()> {
    let f = control_file(data_dir);
    let mut text = std::fs::read_to_string(&f).unwrap_or_default();
    if text.len() > 64 * 1024 {
        anyhow::bail!("{} is full; start the server to apply it", f.display());
    }
    text.push_str(line);
    text.push('\n');
    crate::util::write_private_atomic(&f, text.as_bytes())?;
    Ok(())
}

fn apply_connector_changes(app: &AppState) {
    use std::io::Read;
    let taken = app.control_file.with_extension("applying");
    if std::fs::rename(&app.control_file, &taken).is_err() {
        return;
    }
    let mut text = String::new();
    if let Ok(f) = std::fs::File::open(&taken) {
        let _ = f.take(128 * 1024).read_to_string(&mut text);
    }
    let _ = std::fs::remove_file(&taken);
    for line in text.lines().take(1000) {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("revoke"), Some("all")) => {
                app.store.revoke_all();
                app.audit.log("revoke_all", json!({}));
                tracing::warn!("all connectors signed out");
            }
            (Some("revoke"), Some(id)) => {
                if app.store.revoke(id) {
                    app.audit.log("revoke", json!({"connector": id}));
                    tracing::warn!("connector {id} signed out");
                }
            }
            (Some("grant"), Some(id)) => {
                let keys: Vec<String> = words.take(256).map(crate::util::upgrade_grant).collect();
                if !keys.is_empty() && app.store.set_workspaces(id, &keys) {
                    app.audit
                        .log("grant", json!({"connector": id, "workspaces": keys}));
                    tracing::info!("connector {id} now has: {}", keys.join(", "));
                }
            }
            _ => {}
        }
    }
}

pub async fn serve(app: App) -> anyhow::Result<()> {
    let addr = app.cfg.server.bind;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let ws: Vec<String> = app
        .workspaces
        .all()
        .iter()
        .map(|w| format!("{} ({})", w.name, crate::admin::mode_str(w.mode)))
        .collect();
    tracing::info!("listening on http://{addr}");
    tracing::info!("connector URL  {}", app.cfg.resource_url());
    if ws.is_empty() {
        tracing::warn!("no workspace yet: add one with `workbench-mcp workspace add <name>`");
    } else {
        tracing::info!("workspaces     {}", ws.join(", "));
    }
    app.audit
        .log("start", json!({"bind": addr.to_string(), "workspaces": ws}));
    // Config edits apply even when no agent is calling, so each one is seen
    // on its own: a workspace removed and added back is a new one.
    let watcher = Arc::clone(&app);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            watcher.workspaces.all();
        }
    });
    // On SIGTERM/Ctrl-C: kill every running command (its whole process
    // group), stop accepting, and give open requests 10 s to finish.
    let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel::<()>();
    let app2 = Arc::clone(&app);
    let server = axum::serve(listener, router(app)).with_graceful_shutdown(async move {
        shutdown_signal().await;
        let n = app2.procs.kill_all();
        if n > 0 {
            tracing::info!("killed {n} running command(s)");
        }
        let _ = stopped_tx.send(());
    });
    tokio::select! {
        r = server => r?,
        () = async {
            let _ = stopped_rx.await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        } => tracing::warn!("open requests did not finish in 10 s; exiting"),
    }
    Ok(())
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = term.recv() => {},
    }
    tracing::info!("shutting down");
}
