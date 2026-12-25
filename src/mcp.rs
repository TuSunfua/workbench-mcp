//! MCP over Streamable HTTP: JSON-RPC in, `application/json` out.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::server::App;
use crate::tools::Caller;
use crate::workspace::Workspace;

pub const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const OS: &str = if cfg!(target_os = "macos") {
    "macOS"
} else {
    "Linux"
};

const INSTRUCTIONS: &str = "Every session:
1. use_workspace: the one the owner's request is about (list below; if unclear, ask). Fixed for the session.
2. agent_context (the owner's rules; follow them) and session_memory (recall).
3. Find code with outline, search, find_files; read_file only the lines you need. Edit with edit_file or apply_patch; file_op moves, copies, deletes. run_command runs only the listed programs; if refused, ask the owner instead of working around it.
4. Before you finish, session_memory save.";

const MAX_MCP_SESSIONS: usize = 10_000;
const MCP_SESSION_IDLE: u64 = 7 * 86_400;

fn session_header(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let Some(v) = headers.get("mcp-session-id") else {
        return Ok(None);
    };
    match v.to_str() {
        Ok(s)
            if !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            Ok(Some(s.to_string()))
        }
        _ => Err((StatusCode::BAD_REQUEST, "bad Mcp-Session-Id").into_response()),
    }
}

/// One MCP session: its connector (token family), when it was last seen,
/// and the workspace it picked.
#[derive(Default)]
pub struct McpSession {
    family: String,
    seen: u64,
    workspace: Option<String>,
    /// The workspace's change number this session has been told about.
    rev: u64,
}

/// Bind or check a session id and return its picked workspace. `Err` when
/// the id belongs to another connector.
fn touch_session(app: &App, sid: &str, family: &str) -> Result<Option<String>, ()> {
    let now = crate::util::now_secs();
    let mut m = crate::util::lock(&app.mcp_sessions);
    if let Some(s) = m.get_mut(sid) {
        if s.family != family {
            return Err(());
        }
        s.seen = now;
        return Ok(s.workspace.clone());
    }
    if m.len() >= MAX_MCP_SESSIONS {
        m.retain(|_, s| now.saturating_sub(s.seen) < MCP_SESSION_IDLE);
        if m.len() >= MAX_MCP_SESSIONS {
            if let Some(oldest) = m.iter().min_by_key(|(_, s)| s.seen).map(|(k, _)| k.clone()) {
                m.remove(&oldest);
            }
        }
    }
    // Unknown ids (e.g. after a restart) are adopted by this connector.
    m.insert(
        sid.to_string(),
        McpSession {
            family: family.to_string(),
            seen: now,
            workspace: None,
            rev: 0,
        },
    );
    Ok(None)
}

/// `use_workspace`: fix the session's workspace. Picking again is allowed
/// only for the same one, or when the picked one is no longer granted.
pub fn pick_workspace(c: &Caller, name: &str) -> Result<Arc<Workspace>, String> {
    let names = || {
        c.granted
            .iter()
            .map(|w| w.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let Some(w) = c.granted.iter().find(|w| w.name == name) else {
        return Err(format!("no workspace '{name}'; granted: {}", names()));
    };
    if let Some(cur) = &c.ws {
        if cur.name != name {
            return Err(format!(
                "this session works in '{}' and cannot switch; start a new session for '{name}'",
                cur.name
            ));
        }
        return Ok(Arc::clone(w));
    }
    let Some(sid) = &c.sid else {
        return Err("your client sent no Mcp-Session-Id, so a pick cannot be kept".into());
    };
    let mut m = crate::util::lock(&c.app.mcp_sessions);
    let s = m.entry(sid.clone()).or_default();
    s.family.clone_from(&c.family);
    s.workspace = Some(name.to_string());
    s.rev = w.rev;
    tracing::info!("connector {} works in {name}", c.family);
    Ok(Arc::clone(w))
}

/// When `ws` changed since this session last heard, the change number it
/// had heard of; the session counts as told from now on.
pub fn catch_up(app: &App, sid: &str, ws: &Workspace) -> Option<u64> {
    let mut m = crate::util::lock(&app.mcp_sessions);
    let s = m.get_mut(sid)?;
    if s.workspace.as_deref() != Some(ws.name.as_str()) || s.rev >= ws.rev {
        return None;
    }
    Some(std::mem::replace(&mut s.rev, ws.rev))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        // The scheme name is case-insensitive (RFC 9110 §11.1).
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
}

/// DELETE /mcp: the client ends its MCP session.
pub async fn end_session(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(rec) = bearer(&headers).and_then(|t| app.store.validate_access(t)) else {
        return unauthorized(&app, Some("invalid_token"));
    };
    let sid = match session_header(&headers) {
        Ok(Some(s)) => s,
        Ok(None) => return (StatusCode::BAD_REQUEST, "missing Mcp-Session-Id").into_response(),
        Err(r) => return r,
    };
    let mut m = crate::util::lock(&app.mcp_sessions);
    match m.get(&sid) {
        Some(s) if s.family == rec.family => {
            m.remove(&sid);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => (StatusCode::NOT_FOUND, "unknown session").into_response(),
    }
}

fn unauthorized(app: &App, error: Option<&str>) -> Response {
    let mut r = (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": error.unwrap_or("unauthorized")})),
    )
        .into_response();
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        crate::oauth::www_authenticate(app, error),
    );
    r
}

fn rpc_error(id: Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":msg}})
}

pub async fn handle(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(token) = bearer(&headers) else {
        return unauthorized(&app, None);
    };
    let Some(rec) = app.store.validate_access(token) else {
        return unauthorized(&app, Some("invalid_token"));
    };
    // No granted workspace left in the config: connect again to pick some.
    let granted = app.workspaces.granted(&rec.workspaces);
    if granted.is_empty() {
        return unauthorized(&app, Some("invalid_token"));
    }
    if let Some(v) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
    {
        if !VERSIONS.contains(&v) {
            return (StatusCode::BAD_REQUEST, "unsupported MCP-Protocol-Version").into_response();
        }
    }
    let mut sid = match session_header(&headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut picked = None;
    if let Some(s) = &sid {
        match touch_session(&app, s, &rec.family) {
            Ok(p) => picked = p,
            Err(()) => return (StatusCode::NOT_FOUND, "unknown session").into_response(),
        }
    }
    let is_init = |m: &Value| m.get("method").and_then(|v| v.as_str()) == Some("initialize");
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(rpc_error(Value::Null, -32700, "parse error")),
            )
                .into_response()
        }
    };
    let starts = match &msg {
        Value::Array(items) => items.iter().any(is_init),
        m => is_init(m),
    };
    let mut new_sid = None;
    if starts {
        let s = loop {
            let s = crate::util::new_id();
            if !crate::util::lock(&app.mcp_sessions).contains_key(&s) {
                break s;
            }
        };
        let _ = touch_session(&app, &s, &rec.family);
        sid = Some(s.clone());
        new_sid = Some(s);
        picked = None;
    }
    let ws = picked.and_then(|p| granted.iter().find(|w| w.name == p).cloned());
    let ctx = Caller {
        app: app.clone(),
        client_id: rec.client_id,
        family: rec.family,
        sid,
        granted,
        ws,
    };
    let mut resp = respond(&ctx, msg).await;
    if let Some(s) = new_sid {
        if let Ok(v) = header::HeaderValue::from_str(&s) {
            resp.headers_mut().insert("mcp-session-id", v);
        }
    }
    resp
}

async fn respond(ctx: &Caller, msg: Value) -> Response {
    match msg {
        Value::Array(items) => {
            if items.is_empty() || items.len() > 50 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(rpc_error(Value::Null, -32600, "invalid batch")),
                )
                    .into_response();
            }
            let mut out = Vec::new();
            for m in items {
                if let Some(r) = process(ctx, m).await {
                    out.push(r);
                }
            }
            if out.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(Value::Array(out)).into_response()
            }
        }
        m => match process(ctx, m).await {
            Some(r) => Json(r).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        },
    }
}

async fn process(ctx: &Caller, msg: Value) -> Option<Value> {
    let (app, client_id) = (&ctx.app, ctx.client_id.as_str());
    let Some(obj) = msg.as_object() else {
        return Some(rpc_error(Value::Null, -32600, "invalid request"));
    };
    let method = obj.get("method").and_then(|m| m.as_str())?; // responses are ignored
    let Some(id) = obj.get("id").cloned() else {
        return None; // notification
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let req = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ver = if VERSIONS.contains(&req) {
                req
            } else {
                VERSIONS[0]
            };
            let info = params
                .pointer("/clientInfo/name")
                .and_then(|v| v.as_str())
                .map(|n| n.chars().take(80).collect::<String>());
            if let Some(n) = &info {
                let mut m = crate::util::lock(&app.client_info);
                if m.len() < 1000 {
                    m.insert(client_id.to_string(), n.clone());
                }
            }
            app.audit.log(
                "initialize",
                json!({"client_id": client_id, "version": ver, "client_info": info}),
            );
            Ok(json!({
                "protocolVersion": ver,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {
                    "name": "workbench-mcp",
                    "title": "Workbench",
                    "version": env!("CARGO_PKG_VERSION"),
                    "icons": [{
                        "src": format!("{}/icon.png", app.cfg.public_origin()),
                        "mimeType": "image/png",
                        "sizes": ["192x192"],
                    }],
                },
                "instructions": instructions(ctx),
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(crate::tools::list(ctx)),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string();
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            if app.tool_rate.hit() {
                let summary = summarize(&args);
                let t = Instant::now();
                let (text, is_error) = crate::tools::call(ctx, &name, args).await;
                app.audit.log(
                    "tool",
                    json!({
                        "client_id": client_id,
                        "tool": name,
                        "args": summary,
                        "error": is_error,
                        "ms": t.elapsed().as_millis() as u64,
                        "out_chars": text.len(),
                    }),
                );
                Ok(tool_result(text, is_error))
            } else {
                Ok(tool_result(
                    format!(
                        "error: tool call rate limit reached; retry in {}s",
                        app.tool_rate.seconds_left().max(1)
                    ),
                    true,
                ))
            }
        }
        _ => Err((-32601, "method not found")),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
        Err((c, m)) => rpc_error(id, c, m),
    })
}

/// The fixed steps plus the granted workspaces. A session always starts
/// with no workspace, so the agent's first call is the same everywhere.
fn instructions(c: &Caller) -> String {
    format!(
        "Tools act on the owner's {OS} machine. {INSTRUCTIONS}\n{}",
        crate::tools::workspace_list(c)
    )
}

fn tool_result(text: String, is_error: bool) -> Value {
    json!({"content":[{"type":"text","text":text}],"isError":is_error})
}

/// Keep only non-content arguments for the audit log.
fn summarize(args: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(o) = args.as_object() {
        for k in [
            "path",
            "glob",
            "pattern",
            "program",
            "args",
            "cwd",
            "id",
            "offset",
            "limit",
            "overwrite",
            "action",
            "to",
            "recursive",
        ] {
            if let Some(v) = o.get(k) {
                let v = match v {
                    Value::String(s) if s.len() > 200 => {
                        Value::String(format!("{}…", &s[..crate::util::floor_boundary(s, 200)]))
                    }
                    other => other.clone(),
                };
                out.insert(k.into(), v);
            }
        }
        if let Some(e) = o.get("edits").and_then(|e| e.as_array()) {
            out.insert("edits".into(), json!(e.len()));
        }
        if let Some(c) = o.get("content").and_then(|c| c.as_str()) {
            out.insert("content_bytes".into(), json!(c.len()));
        }
    }
    Value::Object(out)
}
