//! MCP over Streamable HTTP, stateless: every POST /mcp carries JSON-RPC and gets
//! a plain `application/json` reply (no SSE, no session id). That is all a
//! tools-only server needs and keeps the attack surface small.

use std::time::Instant;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::server::App;

pub const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str =
    "Tools act on the owner's own Linux machine, confined to workspace roots. \
Start with agent_context (the owner's CLAUDE.md/AGENTS.md/rules for your agent; follow them) and \
server_info. Search or find before reading; read line ranges, not whole large files. \
To change code: for anything beyond a small edit, work in your own sandbox if you have one \
(clone the repo at the commit `git rev-parse HEAD` shows, apply `git diff HEAD` to match local \
changes, edit and test there), then send one unified diff with apply_patch. Use edit_file for \
small single-file edits. Commands run without a shell from an allowlist.";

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
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        });
    let Some(token) = token else {
        return unauthorized(&app, None);
    };
    let Some(rec) = app.store.validate_access(token.trim()) else {
        return unauthorized(&app, Some("invalid_token"));
    };
    if let Some(v) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
    {
        if !VERSIONS.contains(&v) {
            return (StatusCode::BAD_REQUEST, "unsupported MCP-Protocol-Version").into_response();
        }
    }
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
                if let Some(r) = process(&app, m, &rec.client_id).await {
                    out.push(r);
                }
            }
            if out.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(Value::Array(out)).into_response()
            }
        }
        m => match process(&app, m, &rec.client_id).await {
            Some(r) => Json(r).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        },
    }
}

async fn process(app: &App, msg: Value, client_id: &str) -> Option<Value> {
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
                let mut m = app.client_info.lock().unwrap();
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
                "serverInfo": {"name": "workbench-mcp", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(crate::tools::list(app)),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string();
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            if !app.tool_rate.hit() {
                Ok(tool_result(
                    "error: rate limit reached; slow down".into(),
                    true,
                ))
            } else {
                let summary = summarize(&args);
                let t = Instant::now();
                let (text, is_error) = crate::tools::call(app, &name, args, client_id).await;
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
            }
        }
        _ => Err((-32601, "method not found")),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
        Err((c, m)) => rpc_error(id, c, m),
    })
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
