//! Built-in single-owner OAuth 2.1 authorization server, shaped for claude.ai
//! custom connectors: RFC 9728 protected-resource metadata, RFC 8414 AS metadata,
//! RFC 7591 dynamic client registration (public clients, redirect URI allowlist),
//! authorization code + mandatory S256 PKCE, rotating refresh tokens.
//!
//! The owner approves each connection on a consent page by typing their local
//! password (+ TOTP code). Nothing secret ever passes through the chat.

pub mod secrets;
pub mod store;

use std::collections::HashMap;
use std::sync::Arc;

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

fn redirect_allowed(app: &App, uri: &str) -> bool {
    if app.cfg.oauth.allowed_redirect_uris.iter().any(|u| u == uri) {
        return true;
    }
    app.cfg.oauth.allow_loopback_redirects && is_loopback_callback(uri)
}

fn is_loopback_callback(uri: &str) -> bool {
    match url::Url::parse(uri) {
        Ok(u) => {
            u.scheme() == "http"
                && matches!(u.host_str(), Some("localhost") | Some("127.0.0.1"))
                && u.path() == "/callback"
                && u.query().is_none()
                && u.fragment().is_none()
                && u.username().is_empty()
        }
        Err(_) => false,
    }
}

/// Exact match, or (when loopback is enabled) same loopback host+path with any port.
fn redirect_matches(app: &App, registered: &[String], given: &str) -> bool {
    if registered.iter().any(|r| r == given) {
        return true;
    }
    if app.cfg.oauth.allow_loopback_redirects && is_loopback_callback(given) {
        let g = url::Url::parse(given).unwrap();
        return registered.iter().any(|r| {
            url::Url::parse(r)
                .map(|r| is_loopback_callback(r.as_str()) && r.host_str() == g.host_str())
                .unwrap_or(false)
        });
    }
    false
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
    if uris.is_empty() || uris.len() > 5 {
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
        .map(String::from);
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
    let Some(client) = app.store.client(&client_id) else {
        return error_page("Unknown client. Remove and re-add the connector in Claude.");
    };
    if !redirect_matches(&app, &client.redirect_uris, &redirect_uri) {
        return error_page("redirect_uri does not match the registered client.");
    }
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
    if q.get("code_challenge_method").map(String::as_str) != Some("S256") || challenge.len() != 43 {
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
    };
    let id = app.store.create_pending(pending.clone());
    consent(&app, &id, &pending, client.client_name.as_deref(), None)
}

fn consent(app: &App, id: &str, p: &Pending, name: Option<&str>, err: Option<&str>) -> Response {
    let host = url::Url::parse(&p.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let mut body = String::new();
    body.push_str(&format!(
        "<p><b>{}</b> wants access to this machine.</p>\
         <ul><li>After approval you will be sent to: <b>{}</b></li>\
         <li>Access: {} mode, workspaces: {}</li></ul>",
        html_escape(name.unwrap_or("An unnamed client")),
        html_escape(&host),
        match app.cfg.server.mode {
            crate::config::Mode::ReadOnly => "read-only",
            crate::config::Mode::ReadWrite => "read-write",
        },
        html_escape(
            &app.guard
                .roots()
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ));
    if host != "claude.ai" {
        body.push_str("<p class=err>Warning: this is not claude.ai. Only approve if you started this connection yourself.</p>");
    }
    if let Some(e) = err {
        body.push_str(&format!("<p class=err>{}</p>", html_escape(e)));
    }
    let totp = if app.secrets.totp_enabled() {
        "<label>Authenticator code<input name=totp inputmode=numeric autocomplete=one-time-code pattern='[0-9]{6}' required></label>"
    } else {
        ""
    };
    body.push_str(&format!(
        "<form method=post action=/authorize>\
         <input type=hidden name=pending value='{}'>\
         <label>Owner password<input type=password name=password autocomplete=current-password required autofocus></label>{}\
         <div class=row><button name=action value=approve>Approve</button>\
         <button name=action value=deny formnovalidate class=sec>Deny</button></div></form>",
        html_escape(id),
        totp
    ));
    (
        StatusCode::OK,
        Html(page("Connect to workbench-mcp", &body)),
    )
        .into_response()
}

pub async fn authorize_post(
    State(app): State<App>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let id = f.get("pending").cloned().unwrap_or_default();
    let Some(p) = app.store.pending(&id) else {
        return error_page("This request expired. Start the connection again from Claude.");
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
    let name = app.store.client(&p.client_id).and_then(|c| c.client_name);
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
        );
    }
    let password = f.get("password").cloned().unwrap_or_default();
    let totp = f.get("totp").cloned().unwrap_or_default();
    let secrets = Arc::clone(&app.secrets);
    let ok = tokio::task::spawn_blocking(move || {
        // Evaluate both so timing does not reveal which factor failed.
        let pw = secrets.verify_password(&password);
        let t = secrets.verify_totp(&totp, now_secs());
        pw && t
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
        );
    }
    let Some(p) = app.store.take_pending(&id) else {
        return error_page("This request expired. Start the connection again from Claude.");
    };
    let code = app.store.issue_code(&p);
    app.audit.log(
        "consent_approved",
        json!({ "client_id": p.client_id, "client_name": name }),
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
    if app.store.client(&client_id).is_none() {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client");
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
            f.get("code").map(String::as_str).unwrap_or(""),
            &client_id,
            f.get("redirect_uri").map(String::as_str).unwrap_or(""),
            f.get("code_verifier").map(String::as_str).unwrap_or(""),
        ),
        Some("refresh_token") => app.store.refresh(
            f.get("refresh_token").map(String::as_str).unwrap_or(""),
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

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content='width=device-width,initial-scale=1'>\
         <title>{t}</title><style>\
         body{{font:16px system-ui,sans-serif;max-width:460px;margin:40px auto;padding:0 16px;color:#222}}\
         h1{{font-size:20px}}label{{display:block;margin:12px 0}}input{{display:block;width:100%;padding:8px;margin-top:4px;box-sizing:border-box}}\
         .row{{display:flex;gap:8px;margin-top:16px}}button{{padding:10px 16px;border:0;border-radius:6px;background:#1a56db;color:#fff;font-size:15px}}\
         button.sec{{background:#999}}.err{{color:#b00020}}\
         @media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}input{{background:#222;color:#eee;border:1px solid #444}}}}\
         </style></head><body><h1>{t}</h1>{b}</body></html>",
        t = html_escape(title),
        b = body
    )
}
