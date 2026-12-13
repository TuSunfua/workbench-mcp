//! Single-owner OAuth 2.1 authorization server. See docs/security.md.

pub mod secrets;
pub mod store;

use std::collections::HashMap;
use std::fmt::Write as _;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use serde_json::{json, Value};

use crate::server::App;
use crate::util::{html_escape, now_secs};
use store::{GrantError, Pending};

pub fn www_authenticate(app: &App, error: Option<&str>) -> HeaderValue {
    let meta = format!(
        "{}/.well-known/oauth-protected-resource",
        app.cfg.public_origin()
    );
    let v = match error {
        Some(e) => format!(r#"Bearer error="{e}", resource_metadata="{meta}", scope="mcp""#),
        None => format!(r#"Bearer resource_metadata="{meta}", scope="mcp""#),
    };
    HeaderValue::from_str(&v).unwrap_or_else(|_| HeaderValue::from_static("Bearer"))
}

pub async fn protected_resource(State(app): State<App>) -> Json<Value> {
    let origin = app.cfg.public_origin();
    Json(json!({
        "resource": app.cfg.resource_url(),
        "authorization_servers": [origin],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
        "resource_name": "workbench-mcp",
    }))
}

pub async fn as_metadata(State(app): State<App>) -> Json<Value> {
    let o = app.cfg.public_origin();
    Json(json!({
        "issuer": o,
        "logo_uri": format!("{o}/icon.png"),
        "authorization_endpoint": format!("{o}/authorize"),
        "token_endpoint": format!("{o}/token"),
        "registration_endpoint": format!("{o}/register"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["mcp", "offline_access"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
    }))
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response()
}

/// `http://localhost|127.0.0.1|[::1]:<port>/<path>` with no query or credentials:
/// the RFC 8252 redirect used by CLI/IDE agents.
fn is_loopback(uri: &str) -> bool {
    match url::Url::parse(uri) {
        Ok(u) => {
            u.scheme() == "http"
                && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
                && u.query().is_none()
                && u.fragment().is_none()
                && u.username().is_empty()
                && u.password().is_none()
        }
        Err(_) => false,
    }
}

/// May a client use this redirect URI at all?
fn redirect_allowed(app: &App, uri: &str) -> bool {
    app.cfg.oauth.allowed_redirect_uris.iter().any(|u| u == uri)
        || (app.cfg.oauth.allow_loopback_redirects && is_loopback(uri))
}

/// The redirect used at /authorize must be allowed now and be one the client
/// declared. Loopback URIs match with any port (RFC 8252 §7.3).
fn redirect_matches(app: &App, registered: &[String], given: &str) -> bool {
    if !redirect_allowed(app, given) {
        return false;
    }
    if registered.iter().any(|r| r == given) {
        return true;
    }
    let Some(g) = is_loopback(given)
        .then(|| url::Url::parse(given).ok())
        .flatten()
    else {
        return false;
    };
    registered.iter().any(|r| {
        is_loopback(r)
            && url::Url::parse(r)
                .is_ok_and(|r| r.host_str() == g.host_str() && r.path() == g.path())
    })
}

/// A client keeps working only while one of its redirect URIs (for a CIMD
/// client: one the owner approved) is still allowed by the config.
fn client_still_allowed(app: &App, c: &store::Client) -> bool {
    c.redirect_uris.iter().any(|u| redirect_allowed(app, u))
}

/// A PKCE S256 challenge is base64url(SHA-256), i.e. 43 base64url characters.
fn valid_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// CIMD clients (https `client_id`). The document is never fetched; the redirect URI decides.
fn cimd_client(app: &App, client_id: &str, redirect_uri: &str) -> Result<(), &'static str> {
    let u = url::Url::parse(client_id).map_err(|_| "client_id is not a valid URL")?;
    if u.scheme() != "https" || u.host_str().is_none() || u.fragment().is_some() {
        return Err("client_id URL must be https");
    }
    if redirect_allowed(app, redirect_uri) {
        Ok(())
    } else {
        Err("this app's redirect URI is not allowed by the server (oauth.allowed_redirect_uris)")
    }
}

pub async fn register(State(app): State<App>, body: Bytes) -> Response {
    if !app.registrations.hit() {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_client_metadata",
            "registration rate limit",
        );
    }
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "body must be JSON",
            )
        }
    };
    let uris: Vec<String> = v
        .get("redirect_uris")
        .and_then(|u| u.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if uris.is_empty() || uris.len() > 5 || uris.iter().any(|u| u.len() > 512) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris required",
        );
    }
    if let Some(bad) = uris.iter().find(|u| !redirect_allowed(&app, u)) {
        app.audit
            .log("register_refused", json!({ "redirect_uri": bad }));
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uri is not in this server's allowlist",
        );
    }
    let name = v
        .get("client_name")
        .and_then(|n| n.as_str())
        .map(|n| n.chars().take(100).collect::<String>());
    match app.store.register(name.clone(), uris.clone()) {
        Ok(c) => {
            app.audit.log(
                "register",
                json!({ "client_id": c.client_id, "client_name": name }),
            );
            (
                StatusCode::CREATED,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({
                    "client_id": c.client_id,
                    "client_id_issued_at": c.created_at,
                    "client_name": c.client_name,
                    "redirect_uris": c.redirect_uris,
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })),
            )
                .into_response()
        }
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", e),
    }
}

fn granted_scope(requested: Option<&String>) -> String {
    let mut out = vec!["mcp"];
    if let Some(r) = requested {
        if r.split_whitespace().any(|s| s == "offline_access") {
            out.push("offline_access");
        }
    }
    out.join(" ")
}

fn resource_ok(app: &App, resource: Option<&String>) -> bool {
    match resource {
        None => true,
        Some(r) => {
            let r = r.trim_end_matches('/');
            r == app.cfg.resource_url() || r == app.cfg.public_origin()
        }
    }
}

fn redirect_with(uri: &str, pairs: &[(&str, &str)]) -> Response {
    match url::Url::parse(uri) {
        Ok(mut u) => {
            {
                let mut q = u.query_pairs_mut();
                for (k, v) in pairs {
                    q.append_pair(k, v);
                }
            }
            (
                StatusCode::SEE_OTHER,
                [
                    (header::LOCATION, u.to_string()),
                    (header::CACHE_CONTROL, "no-store".into()),
                ],
            )
                .into_response()
        }
        Err(_) => error_page("Invalid redirect URI."),
    }
}

fn error_page(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Html(page(
            "Cannot connect",
            &format!("<p class=err>{}</p>", html_escape(msg)),
        )),
    )
        .into_response()
}

pub async fn authorize_get(
    State(app): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let client_id = q.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = q.get("redirect_uri").cloned().unwrap_or_default();
    let client = if client_id.starts_with("https://") {
        if let Err(e) = cimd_client(&app, &client_id, &redirect_uri) {
            app.audit.log(
                "authorize_refused",
                json!({ "client_id": client_id, "redirect_uri": redirect_uri, "reason": e }),
            );
            return error_page(e);
        }
        app.store
            .client(&client_id)
            .unwrap_or_else(|| store::Store::cimd(&client_id))
    } else {
        let Some(client) = app.store.client(&client_id) else {
            return error_page("Unknown client. Remove and re-add the connector in your agent.");
        };
        if !redirect_matches(&app, &client.redirect_uris, &redirect_uri) {
            app.audit.log(
                "authorize_refused",
                json!({ "client_id": client_id, "redirect_uri": redirect_uri }),
            );
            return error_page(
                "redirect_uri is not allowed for this client (see oauth.allowed_redirect_uris).",
            );
        }
        client
    };
    let state = q.get("state").cloned();
    let st = state.clone().unwrap_or_default();
    let fail = |e: &str, d: &str| {
        let mut p = vec![("error", e), ("error_description", d)];
        if !st.is_empty() {
            p.push(("state", st.as_str()));
        }
        redirect_with(&redirect_uri, &p)
    };
    if q.get("response_type").map(String::as_str) != Some("code") {
        return fail("unsupported_response_type", "only code is supported");
    }
    let challenge = q.get("code_challenge").cloned().unwrap_or_default();
    if q.get("code_challenge_method").map(String::as_str) != Some("S256")
        || !valid_challenge(&challenge)
    {
        return fail("invalid_request", "S256 PKCE is required");
    }
    if !resource_ok(&app, q.get("resource")) {
        return fail("invalid_target", "unknown resource");
    }
    let pending = Pending {
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        state,
        code_challenge: challenge,
        scope: granted_scope(q.get("scope")),
        created: now_secs(),
        workspaces: vec![],
    };
    if app.workspaces.all().is_empty() {
        return error_page(
            "There is no workspace to grant yet. On the server run `workbench-mcp workspace add <name>`, then connect again.",
        );
    }
    let id = app.store.create_pending(pending.clone());
    consent(
        &app,
        &id,
        &pending,
        client.client_name.as_deref(),
        None,
        &[],
    )
}

/// The approval page. With several workspaces the owner ticks the ones this
/// connector may use (`checked` keeps the ticks after a failed attempt).
fn consent(
    app: &App,
    id: &str,
    p: &Pending,
    name: Option<&str>,
    err: Option<&str>,
    checked: &[String],
) -> Response {
    let loopback = is_loopback(&p.redirect_uri);
    let host = url::Url::parse(&p.redirect_uri)
        .ok()
        .map(|u| match u.port() {
            Some(port) => format!("{}:{port}", u.host_str().unwrap_or("")),
            None => u.host_str().unwrap_or("").to_string(),
        })
        .unwrap_or_default();
    // The client's name and id are self-asserted; the redirect host is what counts.
    let app_label = match name {
        Some(n) => format!("{n} (name given by the app itself)"),
        None if p.client_id.starts_with("https://") => p.client_id.clone(),
        None => "An unnamed app".to_string(),
    };
    let mut body = String::new();
    let _ = write!(
        body,
        "<p><b>{}</b> wants to read and change code on this machine. \
         After you approve, you return to <code>{}</code>.</p>",
        html_escape(&app_label),
        html_escape(&host),
    );
    if loopback {
        body.push_str("<p class=note>This is a local app (CLI or IDE agent). Approve only if you just started this connection yourself on that computer: any program there can listen on a localhost port.</p>");
    }
    if let Some(e) = err {
        let _ = write!(body, "<p class=err>{}</p>", html_escape(e));
    }
    let all = app.workspaces.all();
    let row = |w: &crate::workspace::Workspace, input: &str| {
        let projects: Vec<String> = w
            .projects
            .iter()
            .map(|p| p.path.display().to_string())
            .collect();
        let mode = if w.writable() {
            "read-write"
        } else {
            "read-only"
        };
        format!(
            "<label class=ws>{input}<span><span class=name>{}</span> <span class=mode>{mode}</span>{}\
             <span class=paths>{}</span></span></label>",
            html_escape(&w.name),
            w.description
                .as_deref()
                .map(|d| format!("<span class=desc>{}</span>", html_escape(d)))
                .unwrap_or_default(),
            html_escape(&projects.join("  "))
        )
    };
    let mut boxes = String::new();
    if let [w] = all.as_slice() {
        boxes.push_str("<p class=label>Workspace</p><div class=list>");
        let input = format!(
            "<input type=hidden name='ws_{}' value=on>",
            html_escape(&w.key())
        );
        boxes.push_str(&row(w, &input));
    } else {
        boxes.push_str("<p class=label>Workspaces it may use</p><div class=list>");
        for w in all.iter() {
            let input = format!(
                "<input type=checkbox name='ws_{}'{}>",
                html_escape(&w.key()),
                if checked.contains(&w.key()) {
                    " checked"
                } else {
                    ""
                }
            );
            boxes.push_str(&row(w, &input));
        }
    }
    boxes.push_str(
        "</div><p class=hint>It sees nothing outside these. Each session works in one.</p>",
    );
    let totp = if app.secrets().totp_enabled() {
        "<label class=field>Authenticator code<input name=totp inputmode=numeric autocomplete=one-time-code pattern='[0-9]{6}' maxlength=6 required></label>"
    } else {
        ""
    };
    let _ = write!(body,
        "<form method=post action=/authorize>\
         <input type=hidden name=pending value='{}'>{}\
         <label class=field>Owner password<input type=password name=password autocomplete=current-password required autofocus></label>{}\
         <div class=actions><button name=action value=deny formnovalidate class=secondary>Deny</button>\
         <button name=action value=approve>Approve</button></div></form>",
        html_escape(id),
        boxes,
        totp
    );
    (StatusCode::OK, Html(page("Connect an agent", &body))).into_response()
}

pub async fn authorize_post(
    State(app): State<App>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let id = f.get("pending").cloned().unwrap_or_default();
    let Some(p) = app.store.pending(&id) else {
        return error_page("This request expired. Start the connection again from your agent.");
    };
    let st = p.state.clone().unwrap_or_default();
    if f.get("action").map(String::as_str) != Some("approve") {
        app.store.take_pending(&id);
        app.audit
            .log("consent_denied", json!({ "client_id": p.client_id }));
        let mut pairs = vec![("error", "access_denied")];
        if !st.is_empty() {
            pairs.push(("state", st.as_str()));
        }
        return redirect_with(&p.redirect_uri, &pairs);
    }
    let name = app
        .store
        .client(&p.client_id)
        .or_else(|| {
            p.client_id
                .starts_with("https://")
                .then(|| store::Store::cimd(&p.client_id))
        })
        .and_then(|c| c.client_name);
    let all = app.workspaces.all();
    // Keys, not names: a workspace replaced after the page was shown is not
    // granted by a tick on the old one.
    let grant: Vec<String> = all
        .iter()
        .map(|w| w.key())
        .filter(|k| f.contains_key(&format!("ws_{k}")))
        .collect();
    if grant.is_empty() {
        return consent(
            &app,
            &id,
            &p,
            name.as_deref(),
            Some("Pick at least one workspace."),
            &grant,
        );
    }
    if app.login_failures.exhausted() {
        return consent(
            &app,
            &id,
            &p,
            name.as_deref(),
            Some(&format!(
                "Too many failed attempts. Try again in {} s (or restart the server).",
                app.login_failures.seconds_left()
            )),
            &grant,
        );
    }
    let password = f.get("password").cloned().unwrap_or_default();
    let totp = f.get("totp").cloned().unwrap_or_default();
    let secrets = app.secrets();
    let ok = tokio::task::spawn_blocking(move || {
        // Evaluate both so timing does not reveal which factor failed; the
        // TOTP step is only consumed once the password is known to be right.
        let pw = secrets.verify_password(&password);
        let step = secrets.totp_step(&totp, now_secs());
        pw && step.is_some_and(|s| secrets.commit_totp(s))
    })
    .await
    .unwrap_or(false);
    if !ok {
        app.login_failures.hit();
        app.audit
            .log("login_failed", json!({ "client_id": p.client_id }));
        return consent(
            &app,
            &id,
            &p,
            name.as_deref(),
            Some("Wrong password or code."),
            &grant,
        );
    }
    let Some(mut p) = app.store.take_pending(&id) else {
        return error_page("This request expired. Start the connection again from your agent.");
    };
    p.workspaces = grant;
    if p.client_id.starts_with("https://") {
        if let Err(e) = app.store.approve_cimd(&p.client_id, &p.redirect_uri) {
            return error_page(e);
        }
    }
    let code = app.store.issue_code(&p);
    let names: Vec<&str> = p
        .workspaces
        .iter()
        .map(|k| crate::workspace::grant_name(k))
        .collect();
    app.audit.log(
        "consent_approved",
        json!({ "client_id": p.client_id, "client_name": name, "workspaces": names }),
    );
    tracing::info!(
        "connected {} to {}",
        name.as_deref().unwrap_or(&p.client_id),
        names.join(", ")
    );
    let iss = app.cfg.public_origin();
    let mut pairs = vec![("code", code.as_str()), ("iss", iss.as_str())];
    if !st.is_empty() {
        pairs.push(("state", st.as_str()));
    }
    redirect_with(&p.redirect_uri, &pairs)
}

pub async fn token(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if !app.token_rate.hit() {
        return oauth_error(StatusCode::TOO_MANY_REQUESTS, "slow_down", "rate limited");
    }
    let f: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let mut client_id = f.get("client_id").cloned().unwrap_or_default();
    if client_id.is_empty() {
        if let Some(basic) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic "))
        {
            use base64::Engine;
            if let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(basic.trim()) {
                if let Ok(s) = String::from_utf8(dec) {
                    let id = s.split(':').next().unwrap_or("");
                    client_id = url::form_urlencoded::parse(format!("x={id}").as_bytes())
                        .next()
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();
                }
            }
        }
    }
    let Some(client) = app.store.client(&client_id) else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client");
    };
    if !client_still_allowed(&app, &client) {
        // Its redirect URI was removed from oauth.allowed_redirect_uris.
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "this app is no longer allowed by the server",
        );
    }
    if !resource_ok(&app, f.get("resource")) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "unknown resource",
        );
    }
    let res = match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => app.store.exchange_code(
            f.get("code").map_or("", String::as_str),
            &client_id,
            f.get("redirect_uri").map_or("", String::as_str),
            f.get("code_verifier").map_or("", String::as_str),
        ),
        Some("refresh_token") => app.store.refresh(
            f.get("refresh_token").map_or("", String::as_str),
            &client_id,
        ),
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "use authorization_code or refresh_token",
            )
        }
    };
    match res {
        Ok(t) => {
            app.audit.log(
                "token_issued",
                json!({ "client_id": client_id, "grant": f.get("grant_type") }),
            );
            (
                StatusCode::OK,
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::PRAGMA, "no-cache"),
                ],
                Json(t),
            )
                .into_response()
        }
        Err(GrantError::InvalidClient) => {
            oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client")
        }
        Err(GrantError::InvalidGrant(d)) => {
            app.audit.log(
                "token_refused",
                json!({ "client_id": client_id, "reason": d }),
            );
            oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d)
        }
    }
}

pub fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content='width=device-width,initial-scale=1'>\
         <link rel=icon href=/icon.png type=image/png><link rel=apple-touch-icon href=/apple-touch-icon.png><title>{t} · Workbench</title><style>{css}</style></head>\
         <body><main><header><img src=/icon.png alt='' width=24 height=24><span>Workbench</span></header>\
         <h1>{t}</h1>{b}<footer>Only the owner of this machine can approve a connection.</footer></main></body></html>",
        t = html_escape(title),
        b = body,
        css = PAGE_CSS
    )
}

const PAGE_CSS: &str = "\
:root{color-scheme:light dark;--bg:#fff;--fg:#18181b;--mut:#71717a;--line:#e4e4e7;--soft:#fafafa;--btn:#18181b;--btnfg:#fff}\
@media(prefers-color-scheme:dark){:root{--bg:#0c0c0e;--fg:#ececee;--mut:#8b8b94;--line:#27272a;--soft:#141417;--btn:#ececee;--btnfg:#0c0c0e}}\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);\
font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,system-ui,sans-serif;-webkit-font-smoothing:antialiased}\
main{max-width:400px;margin:0 auto;padding:56px 20px 40px}\
header{display:flex;align-items:center;gap:10px;padding-bottom:20px;margin-bottom:28px;border-bottom:1px solid var(--line);font-weight:600}\
header img{border-radius:6px}\
h1{font-size:20px;font-weight:600;letter-spacing:-.01em;margin:0 0 12px}p{margin:0 0 12px}\
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;padding:1px 5px;border:1px solid var(--line);border-radius:4px;background:var(--soft)}\
.label{margin:24px 0 8px;font-size:13px;font-weight:500}\
.list{border:1px solid var(--line);border-radius:8px}\
.ws{display:flex;gap:12px;align-items:flex-start;padding:12px 14px;cursor:pointer}.ws+.ws{border-top:1px solid var(--line)}\
.ws input{margin:3px 0 0;accent-color:var(--fg)}\
.name{font-weight:500}.mode{color:var(--mut);font-size:12px;margin-left:6px}\
.desc,.paths{display:block;color:var(--mut);font-size:13px}.paths{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}\
.hint{margin:8px 0 0;color:var(--mut);font-size:12.5px}\
.field{display:block;margin-top:20px;font-size:13px;font-weight:500}\
.field input{display:block;width:100%;height:38px;margin-top:6px;padding:0 12px;font:inherit;color:inherit;\
background:var(--bg);border:1px solid var(--line);border-radius:6px}\
.field input:focus{outline:none;border-color:var(--fg);box-shadow:0 0 0 1px var(--fg)}\
.actions{display:flex;justify-content:flex-end;gap:8px;margin-top:28px}\
button{height:36px;padding:0 16px;font:inherit;font-weight:500;border-radius:6px;border:1px solid var(--btn);background:var(--btn);color:var(--btnfg);cursor:pointer}\
button.secondary{background:transparent;color:var(--fg);border-color:var(--line)}button:hover{opacity:.88}\
.err,.note{margin:16px 0;padding:10px 12px;border:1px solid;border-radius:6px;font-size:13px}\
.err{color:#b91c1c;border-color:#fca5a5}.note{color:var(--fg);border-color:var(--line);background:var(--soft)}\
@media(prefers-color-scheme:dark){.err{color:#f87171;border-color:#7f1d1d}}\
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--mut);font-size:12px}";
