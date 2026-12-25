//! End-to-end test through the real router: DCR -> consent (password + TOTP)
//! -> code + PKCE -> token -> MCP tool calls -> refresh -> kill switch -> revoke.

use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use workbench_mcp::config::Config;
use workbench_mcp::oauth::secrets::{base32_encode, hash_password, totp_code, AuthFile, Secrets};
use workbench_mcp::server::{router, AppState};
use workbench_mcp::util::{now_secs, sha256_b64};

const HOST: &str = "mcp.example.test";
const PASSWORD: &str = "a long test password";
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";

struct Env {
    _t: tempfile::TempDir,
    app: axum::Router,
    data: std::path::PathBuf,
    ws: std::path::PathBuf,
    config: std::path::PathBuf,
    key: Vec<u8>,
}

fn setup() -> Env {
    setup_with("")
}

fn setup_with(extra: &str) -> Env {
    setup_full(
        "[[workspace]]\nname = \"ws\"\nmode = \"read_write\"\nprojects = [\"{WS}\"]\n",
        extra,
    )
}

/// `workspaces` and `extra` are TOML; {WS} is the main project, {TMP} the temp dir.
fn setup_full(workspaces: &str, extra: &str) -> Env {
    let t = tempfile::tempdir().unwrap();
    // Canonical: the temp dir is behind a symlink on macOS.
    let tmp = std::fs::canonicalize(t.path()).unwrap();
    let ws = tmp.join("ws");
    let data = tmp.join("data");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(t.path().join("two")).unwrap(); // for a second root
    std::fs::write(
        ws.join("src/lib.rs"),
        "pub fn hello() -> &'static str {\n    \"hello\"\n}\n",
    )
    .unwrap();
    std::fs::write(ws.join(".env"), "SECRET=topsecret\n").unwrap();
    std::fs::write(t.path().join("outside.txt"), "outside\n").unwrap();
    let fill = |x: &str| {
        x.replace("{WS}", &ws.display().to_string())
            .replace("{TMP}", &t.path().display().to_string())
    };
    let toml = format!(
        "[server]\npublic_url = \"https://{HOST}\"\ndata_dir = \"{}\"\n{}\n{}",
        data.display(),
        fill(workspaces),
        fill(extra)
    );
    let config = t.path().join("config.toml");
    std::fs::write(&config, &toml).unwrap();
    let cfg = Config::load(&config).unwrap();
    let key = workbench_mcp::util::random_bytes(20);
    let secrets = Secrets::from_parts(AuthFile {
        password_hash: hash_password(PASSWORD).unwrap(),
        totp_secret: Some(base32_encode(&key)),
    })
    .unwrap();
    let state = AppState::new(cfg, secrets, Some(&config), true).unwrap();
    Env {
        _t: t,
        app: router(state),
        data,
        ws,
        config,
        key,
    }
}

async fn send(
    app: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn req(method: &str, uri: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST)
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

async fn rpc(app: &axum::Router, token: &str, method: &str, params: Value) -> Value {
    rpc_in(app, token, None, method, params).await
}

async fn rpc_in(
    app: &axum::Router,
    token: &str,
    sid: Option<&str>,
    method: &str,
    params: Value,
) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    let mut r = req("POST", "/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(s) = sid {
        r = r.header("mcp-session-id", s);
    }
    let (s, _, b) = send(app, r.body(Body::from(body.to_string())).unwrap()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    serde_json::from_str(&b).unwrap()
}

/// A session per token that has picked the token's only workspace, as an
/// agent would on its first call. `None` if the token cannot open one.
async fn picked_session(app: &axum::Router, token: &str) -> Option<String> {
    static SESSIONS: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());
    if let Some((_, sid)) = SESSIONS.lock().unwrap().iter().find(|(t, _)| t == token) {
        return Some(sid.clone());
    }
    let body = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
    let (s, h, b) = send(
        app,
        req("POST", "/mcp")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    if s != StatusCode::OK {
        return None;
    }
    let sid = h.get("mcp-session-id")?.to_str().ok()?.to_string();
    pick_only(app, token, &sid, &b).await;
    SESSIONS
        .lock()
        .unwrap()
        .push((token.to_string(), sid.clone()));
    Some(sid)
}

/// Pick the workspace when the initialize response lists exactly one.
async fn pick_only(app: &axum::Router, token: &str, sid: &str, init_body: &str) {
    let v: Value = serde_json::from_str(init_body).unwrap();
    let instr = v["result"]["instructions"].as_str().unwrap_or_default();
    let names: Vec<&str> = instr
        .lines()
        .filter(|l| !l.starts_with(' ') && l.contains(" (read_"))
        .filter_map(|l| l.split(" (").next())
        .collect();
    if let [only] = names.as_slice() {
        rpc_in(
            app,
            token,
            Some(sid),
            "tools/call",
            json!({"name":"use_workspace","arguments":{"name":only}}),
        )
        .await;
    }
}

async fn tool(app: &axum::Router, token: &str, name: &str, args: Value) -> (String, bool) {
    let sid = picked_session(app, token).await;
    let v = rpc_in(
        app,
        token,
        sid.as_deref(),
        "tools/call",
        json!({"name": name, "arguments": args}),
    )
    .await;
    let r = &v["result"];
    (
        r["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        r["isError"].as_bool().unwrap_or(false),
    )
}

/// Runs the whole OAuth dance and returns (client_id, access, refresh).
async fn connect(e: &Env, step_offset: u64) -> (String, String, String) {
    connect_with(e, step_offset, &[]).await
}

/// Like `connect`, ticking the given workspaces (`("ws_name", "on")`) on the approval page.
async fn connect_with(
    e: &Env,
    step_offset: u64,
    grant: &[(&str, &str)],
) -> (String, String, String) {
    // DCR with a foreign redirect is refused.
    let (s, _, _) = send(
        &e.app,
        req("POST", "/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"redirect_uris":["https://evil.example/cb"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, _, b) = send(
        &e.app,
        req("POST", "/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"redirect_uris":[REDIRECT],"client_name":"Claude <script>","token_endpoint_auth_method":"none"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let client_id = serde_json::from_str::<Value>(&b).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    let verifier = workbench_mcp::util::random_token(40);
    let challenge = sha256_b64(&verifier);
    let q = form(&[
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", REDIRECT),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", "xyz"),
        ("scope", "mcp offline_access"),
        ("resource", &format!("https://{HOST}/mcp")),
    ]);
    let (s, h0, html) = send(
        &e.app,
        req("GET", &format!("/authorize?{q}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h0["referrer-policy"], "same-origin");
    assert!(
        html.contains("Claude &lt;script&gt;"),
        "client name must be escaped"
    );
    assert!(!html.contains("<script>"));
    let pending = html
        .split("name=pending value='")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
        .to_string();

    // Inputs are named ws_<name>@<id>: map the names asked for to them; with
    // one workspace the page carries it as a hidden input.
    let inputs: Vec<String> = html
        .split("name='ws_")
        .skip(1)
        .filter_map(|x| x.split('\'').next())
        .map(|k| format!("ws_{k}"))
        .collect();
    let picked: Vec<String> = if grant.is_empty() {
        inputs.clone()
    } else {
        grant
            .iter()
            .filter_map(|(n, _)| inputs.iter().find(|i| i.starts_with(&format!("{n}@"))))
            .cloned()
            .collect()
    };
    let owned: Vec<(&str, &str)> = picked.iter().map(|k| (k.as_str(), "on")).collect();
    let grant = owned.as_slice();
    let code = format!("{:06}", totp_code(&e.key, now_secs() / 30 + step_offset));
    if html.contains("type=checkbox name='ws_") {
        // With several workspaces, ticking none is refused before the password is checked.
        assert!(html.contains("name='ws_"), "{html}");
        let (s, _, html) = send(
            &e.app,
            req("POST", "/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("origin", format!("https://{HOST}"))
                .body(Body::from(form(&[
                    ("pending", pending.as_str()),
                    ("password", PASSWORD),
                    ("totp", &code),
                    ("action", "approve"),
                ])))
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(html.contains("Pick at least one workspace."), "{html}");
    }

    // Wrong password with the right code: refused, and the code stays usable.
    let (s, _, html) = send(
        &e.app,
        req("POST", "/authorize")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", format!("https://{HOST}"))
            .body(Body::from(form(
                &[
                    &[
                        ("pending", pending.as_str()),
                        ("password", "nope"),
                        ("totp", &code),
                        ("action", "approve"),
                    ],
                    grant,
                ]
                .concat(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("Wrong password"));

    // Right password + the same code (single-use, so later logins use the next step).
    let (s, h, _) = send(
        &e.app,
        req("POST", "/authorize")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", format!("https://{HOST}"))
            .body(Body::from(form(
                &[
                    &[
                        ("pending", pending.as_str()),
                        ("password", PASSWORD),
                        ("totp", &code),
                        ("action", "approve"),
                    ],
                    grant,
                ]
                .concat(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = url::Url::parse(h.get("location").unwrap().to_str().unwrap()).unwrap();
    assert!(loc.as_str().starts_with(REDIRECT));
    let qp: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
    assert_eq!(qp["state"], "xyz");
    assert_eq!(qp["iss"], format!("https://{HOST}"));
    let auth_code = qp["code"].clone();

    // Token exchange with a wrong verifier fails and burns the code.
    let (s, h, b) = send(
        &e.app,
        req("POST", "/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form(&[
                ("grant_type", "authorization_code"),
                ("code", &auth_code),
                ("redirect_uri", REDIRECT),
                ("client_id", &client_id),
                ("code_verifier", &verifier),
                ("resource", &format!("https://{HOST}/mcp")),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    let t: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["scope"], "mcp offline_access");
    (
        client_id,
        t["access_token"].as_str().unwrap().to_string(),
        t["refresh_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn full_flow() {
    let e = setup();

    // Unauthenticated MCP call -> 401 with discovery pointer.
    let (s, h, _) = send(&e.app, req("POST", "/mcp").body(Body::from("{}")).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let wa = h.get("www-authenticate").unwrap().to_str().unwrap();
    assert!(wa.contains(&format!(
        "resource_metadata=\"https://{HOST}/.well-known/oauth-protected-resource\""
    )));

    let (s, _, b) = send(
        &e.app,
        req("GET", "/.well-known/oauth-protected-resource")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let prm: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(prm["resource"], format!("https://{HOST}/mcp"));
    let (_, _, b) = send(
        &e.app,
        req("GET", "/.well-known/oauth-authorization-server")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let asm: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));

    let (client_id, access, refresh) = connect(&e, 0).await;

    // Bad token.
    let (s, h, _) = send(
        &e.app,
        req("POST", "/mcp")
            .header("authorization", "Bearer nope")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("invalid_token"));

    // MCP handshake.
    let init = rpc(&e.app, &access, "initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}})).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let icon = init["result"]["serverInfo"]["icons"][0]["src"]
        .as_str()
        .unwrap();
    assert!(icon.ends_with("/icon.png"), "{icon}");
    let (s, h, _) = send(&e.app, req("GET", "/icon.png").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "image/png");
    assert!(h["cache-control"].to_str().unwrap().starts_with("public"));
    let (s, _, _) = send(
        &e.app,
        req("POST", "/mcp")
            .header("authorization", format!("Bearer {access}"))
            .body(Body::from(
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let list = rpc(&e.app, &access, "tools/list", json!({})).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"read_file") && names.contains(&"edit_file"));
    // tools/list is sent with every agent turn, so it has a size budget.
    let tools_bytes = list["result"]["tools"].to_string().len();
    let instr = init["result"]["instructions"].as_str().unwrap_or("");
    let instr_bytes = instr.split("\nWorkspaces:").next().unwrap_or("").len();
    eprintln!(
        "tools/list {tools_bytes} bytes, {} tools; instructions {instr_bytes} bytes",
        names.len()
    );
    assert!(
        tools_bytes < 7000 && instr_bytes < 560 && instr.len() < 700,
        "tools/list grew"
    );

    // Tools.
    let (txt, err) = tool(&e.app, &access, "read_file", json!({"path":"src/lib.rs"})).await;
    assert!(!err, "{txt}");
    assert!(txt.contains("1|pub fn hello()"));
    assert!(txt.contains("lines 1-3 of 3"));

    let (txt, err) = tool(&e.app, &access, "read_file", json!({"path":".env"})).await;
    assert!(err && txt.contains("deny list"), "{txt}");
    let (txt, err) = tool(
        &e.app,
        &access,
        "read_file",
        json!({"path":"../outside.txt"}),
    )
    .await;
    assert!(err && txt.contains("outside"), "{txt}");
    let (txt, err) = tool(&e.app, &access, "read_file", json!({"path":"/etc/passwd"})).await;
    assert!(err, "{txt}");

    let (txt, _) = tool(&e.app, &access, "search", json!({"pattern":"SECRET|hello"})).await;
    assert!(
        txt.contains("src/lib.rs") && !txt.contains("topsecret"),
        "{txt}"
    );

    let (txt, _) = tool(&e.app, &access, "list_dir", json!({"hidden": true})).await;
    assert!(txt.contains("lib.rs") && !txt.contains(".env"), "{txt}");

    let (txt, err) = tool(&e.app, &access, "edit_file", json!({"path":"src/lib.rs","edits":[{"old_string":"\"hello\"","new_string":"\"xin chào\""}]})).await;
    assert!(!err, "{txt}");
    assert!(std::fs::read_to_string(e.ws.join("src/lib.rs"))
        .unwrap()
        .contains("xin chào"));
    let (txt, err) = tool(
        &e.app,
        &access,
        "edit_file",
        json!({"path":"src/lib.rs","edits":[{"old_string":"nonexistent","new_string":"x"}]}),
    )
    .await;
    assert!(err && txt.contains("not found"));

    // Quick inline edit with a version check: the returned sha256 chains.
    let (txt, _) = tool(&e.app, &access, "read_file", json!({"path":"src/lib.rs"})).await;
    let sha = txt.split("sha256=").nth(1).unwrap()[..12].to_string();
    let (txt, err) = tool(&e.app, &access, "edit_file", json!({"path":"src/lib.rs","old_string":"xin chào","new_string":"chào","expect_sha256":sha})).await;
    assert!(!err && txt.contains("1 replacement(s)"), "{txt}");
    let new_sha = txt.split("sha256=").nth(1).unwrap().trim().to_string();
    let (txt, err) = tool(
        &e.app,
        &access,
        "edit_file",
        json!({"path":"src/lib.rs","old_string":"chào","new_string":"x","expect_sha256":sha}),
    )
    .await;
    assert!(err && txt.contains("changed since you read it"), "{txt}");
    let (txt, err) = tool(&e.app, &access, "edit_file", json!({"path":"src/lib.rs","old_string":"chào","new_string":"xin chào","expect_sha256":new_sha})).await;
    assert!(!err, "{txt}");
    let (txt, err) = tool(
        &e.app,
        &access,
        "edit_file",
        json!({"path":"src/lib.rs","old_string":"x"}),
    )
    .await;
    assert!(err && txt.contains("both"), "{txt}");

    // CRLF file: an LF old_string still matches, and line endings stay CRLF
    // whether new_string uses LF or CRLF.
    std::fs::write(e.ws.join("crlf.txt"), "a\r\nb\r\nc\r\n").unwrap();
    let (txt, err) = tool(
        &e.app,
        &access,
        "edit_file",
        json!({"path":"crlf.txt","old_string":"a\nb","new_string":"A\r\nB"}),
    )
    .await;
    assert!(!err, "{txt}");
    assert_eq!(
        std::fs::read_to_string(e.ws.join("crlf.txt")).unwrap(),
        "A\r\nB\r\nc\r\n"
    );

    // Outline: a file, a dir, and secrets stay hidden.
    let (txt, err) = tool(&e.app, &access, "outline", json!({"path":"src/lib.rs"})).await;
    assert!(!err && txt.contains("1 pub fn hello()"), "{txt}");
    let (txt, err) = tool(&e.app, &access, "outline", json!({})).await;
    assert!(
        !err && txt.contains("src/lib.rs") && txt.contains("1 file,"),
        "{txt}"
    );
    let (txt, err) = tool(&e.app, &access, "outline", json!({"path":".env"})).await;
    assert!(err, "{txt}");

    let (txt, err) = tool(
        &e.app,
        &access,
        "write_file",
        json!({"path":"notes/todo.md","content":"- a\n"}),
    )
    .await;
    assert!(!err, "{txt}");
    let (_, err) = tool(
        &e.app,
        &access,
        "write_file",
        json!({"path":"notes/todo.md","content":"x"}),
    )
    .await;
    assert!(err, "no silent overwrite");
    let (_, err) = tool(
        &e.app,
        &access,
        "write_file",
        json!({"path":".env.local","content":"x"}),
    )
    .await;
    assert!(err);

    let (txt, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"bash","args":["-c","id"]}),
    )
    .await;
    assert!(
        err && txt.contains("not allowed in this workspace"),
        "{txt}"
    );
    if workbench_mcp::policy::command::which("git").is_some() {
        let (txt, _) = tool(
            &e.app,
            &access,
            "run_command",
            json!({"program":"git","args":["status","--short"]}),
        )
        .await;
        assert!(txt.starts_with("(exit "), "{txt}");
        let (txt, err) = tool(
            &e.app,
            &access,
            "run_command",
            json!({"program":"git","args":["diff","--no-index","/etc/passwd","x"]}),
        )
        .await;
        assert!(err, "{txt}");
    }

    // Host / Origin defence.
    let (s, _, _) = send(
        &e.app,
        Request::builder()
            .method("GET")
            .uri("/healthz")
            .header("host", "evil.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::MISDIRECTED_REQUEST);
    let (s, _, _) = send(
        &e.app,
        req("POST", "/mcp")
            .header("origin", "https://evil.example")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Refresh rotation.
    let (s, _, b) = send(
        &e.app,
        req("POST", "/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", &client_id),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let access2 = serde_json::from_str::<Value>(&b).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _, b) = send(
        &e.app,
        req("POST", "/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", &client_id),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(b.contains("invalid_grant"));
    // Reuse revoked the family, so access2 is dead too.
    let (s, _, _) = send(
        &e.app,
        req("POST", "/mcp")
            .header("authorization", format!("Bearer {access2}"))
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // lock + revoke with a fresh connection.
    let (_, access3, _) = connect(&e, 1).await;
    std::fs::write(e.data.join("DISABLED"), "1").unwrap();
    let (s, _, _) = send(
        &e.app,
        req("POST", "/mcp")
            .header("authorization", format!("Bearer {access3}"))
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    std::fs::remove_file(e.data.join("DISABLED")).unwrap();
    workbench_mcp::server::queue_connector_change(&e.data, "revoke all").unwrap();
    let (s, _, _) = send(
        &e.app,
        req("POST", "/mcp")
            .header("authorization", format!("Bearer {access3}"))
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!Path::new(&e.data.join("CONNECTORS")).exists());

    // Audit log has entries but no secrets.
    let audit = std::fs::read_to_string(e.data.join("audit.log")).unwrap();
    assert!(audit.contains("\"tool\":\"read_file\""));
    assert!(!audit.contains(&access) && !audit.contains(PASSWORD) && !audit.contains("xin chào"));
}

#[tokio::test]
async fn login_lockout() {
    let e = setup();
    let (s, _, b) = send(
        &e.app,
        req("POST", "/register")
            .header("content-type", "application/json")
            .body(Body::from(json!({"redirect_uris":[REDIRECT]}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let cid = serde_json::from_str::<Value>(&b).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let q = form(&[
        ("response_type", "code"),
        ("client_id", &cid),
        ("redirect_uri", REDIRECT),
        ("code_challenge", &sha256_b64("x".repeat(43).as_str())),
        ("code_challenge_method", "S256"),
    ]);
    let (_, _, html) = send(
        &e.app,
        req("GET", &format!("/authorize?{q}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let pending = html
        .split("name=pending value='")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
        .to_string();
    let ws = html
        .split("name='")
        .find_map(|x| x.split('\'').next().filter(|n| n.starts_with("ws_")))
        .unwrap()
        .to_string();
    for _ in 0..5 {
        send(
            &e.app,
            req("POST", "/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form(&[
                    ("pending", &pending),
                    ("password", "bad"),
                    ("totp", "000000"),
                    ("action", "approve"),
                    (&ws, "on"),
                ])))
                .unwrap(),
        )
        .await;
    }
    // Even the right credentials are refused while locked.
    let code = format!("{:06}", totp_code(&e.key, now_secs() / 30));
    let (s, _, html) = send(
        &e.app,
        req("POST", "/authorize")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form(&[
                ("pending", &pending),
                ("password", PASSWORD),
                ("totp", &code),
                ("action", "approve"),
                (&ws, "on"),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("Too many failed attempts"));
}

#[tokio::test]
async fn command_timeout_and_paging() {
    if workbench_mcp::policy::command::which("sleep").is_none()
        || workbench_mcp::policy::command::which("seq").is_none()
    {
        return;
    }
    let e = setup_with(
        "[[command]]\nprogram = \"sleep\"\n[[command]]\nprogram = \"seq\"\n\
         [limits]\ncommand_wait_secs = 2\n",
    );
    let (_, access, _) = connect(&e, 0).await;
    let t = std::time::Instant::now();
    let (txt, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sleep","args":["30"],"timeout_secs":1}),
    )
    .await;
    assert!(err && txt.contains("TIMED OUT"), "{txt}");
    assert!(t.elapsed().as_secs() < 10);

    // Longer than a call waits: two run side by side, each call returns at
    // once (wait_secs 0) or after command_wait_secs, and read_output waits on.
    let t = std::time::Instant::now();
    let (a, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sleep","args":["3"],"wait_secs":0}),
    )
    .await;
    assert!(!err && a.contains("(running 0s, id=2)"), "{a}");
    let (b, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sleep","args":["3"]}),
    )
    .await;
    assert!(
        !err && b.contains("id=3)") && b.contains("still running"),
        "{b}"
    );
    let (b, err) = tool(&e.app, &access, "read_output", json!({"id": 3})).await;
    assert!(!err && b.contains("(exit 0,"), "{b}");
    let (a, err) = tool(&e.app, &access, "read_output", json!({"id": 2})).await;
    assert!(!err && a.contains("(exit 0,"), "{a}");
    assert!(t.elapsed().as_secs() < 6, "they ran in parallel");

    let (txt, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"seq","args":["1","200000"]}),
    )
    .await;
    assert!(!err);
    assert!(txt.len() <= 40_000, "{}", txt.len());
    assert!(txt.contains("\n200000\n"), "tail is kept");
    let id = txt
        .split("read_output id=")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    let (page, err) = tool(
        &e.app,
        &access,
        "read_output",
        json!({"id": id.parse::<u64>().unwrap(), "offset": 0, "limit": 100}),
    )
    .await;
    assert!(!err && page.starts_with("[bytes 0-100 of"), "{page}");
}

#[tokio::test]
async fn agent_context_profiles() {
    let t2 = tempfile::tempdir().unwrap();
    let home = t2.path().join("dotclaude");
    let e = setup_with(&format!(
        "[context.profiles.claude]\nhome_dir = \"{}\"\nuser_files = [\"CLAUDE.md\", \"skills/*/SKILL.md\"]\n\
         project_files = [\"CLAUDE.md\"]\nclaude_auto_memory = true\nmatch_clients = [\"claude\"]\n",
        home.display()
    ));
    let ws = std::fs::canonicalize(&e.ws).unwrap();
    let w = |p: &Path, s: &str| {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    };
    w(
        &home.join("CLAUDE.md"),
        "Always use tabs.\nkey sk-ant-api03-abcdefghijklmnopqrstuvwx\n",
    );
    w(&home.join(".credentials.json"), "{\"SECRETCRED\":1}");
    w(
        &home.join("settings.json"),
        "{\"env\":{\"X\":\"SECRETSET\"}}",
    );
    w(
        &home.join("skills/rust/SKILL.md"),
        "---\nname: rust\ndescription: Rust helper\n---\nSKILLBODY\n",
    );
    let enc = workbench_mcp::tools::context::encode_project(&ws);
    w(
        &home.join(format!("projects/{enc}/memory/MEMORY.md")),
        "MEMNOTE\n",
    );
    w(
        &home.join(format!("projects/{enc}/abc.jsonl")),
        "TRANSCRIPT\n",
    );
    w(&ws.join("CLAUDE.md"), "ROOTRULE see @docs/extra.md\n");
    w(&ws.join("docs/extra.md"), "EXTRA\n");
    w(&ws.join("AGENTS.md"), "AGENTSRULE\n");
    w(&ws.join("sub/CLAUDE.md"), "SUBRULE\n");

    let (_, access, _) = connect(&e, 0).await;
    let (t, err) = tool(&e.app, &access, "agent_context", json!({"path":"sub"})).await;
    assert!(!err, "{t}");
    assert!(
        t.starts_with("Owner's instructions (detected profile claude"),
        "{t}"
    );
    for want in [
        "Always use tabs",
        "[redacted]",
        "MEMNOTE",
        "ROOTRULE",
        "SUBRULE",
        "Rust helper",
        "=== docs/extra.md ===\nEXTRA",
    ] {
        assert!(t.contains(want), "missing {want}: {t}");
    }
    for bad in [
        "sk-ant-api03",
        "SECRETCRED",
        "SECRETSET",
        "SKILLBODY",
        "TRANSCRIPT",
        "AGENTSRULE",
    ] {
        assert!(!t.contains(bad), "leaked {bad}: {t}");
    }
    let skill = home.join("skills/rust/SKILL.md");
    let (t, err) = tool(&e.app, &access, "agent_context", json!({"file": skill})).await;
    assert!(!err && t.contains("SKILLBODY"), "{t}");
    for f in [
        home.join(".credentials.json"),
        home.join("settings.json"),
        home.join("skills/../.credentials.json"),
        home.join(format!("projects/{enc}/abc.jsonl")),
    ] {
        let (t, err) = tool(&e.app, &access, "agent_context", json!({"file": f})).await;
        assert!(err, "{f:?} should be refused: {t}");
    }
    let (t, err) = tool(&e.app, &access, "agent_context", json!({"agent":"codex"})).await;
    assert!(
        !err && t.contains("AGENTSRULE") && !t.contains("ROOTRULE"),
        "{t}"
    );
    let (_, err) = tool(&e.app, &access, "agent_context", json!({"agent":"nope"})).await;
    assert!(err);

    w(&ws.join("sub/CLAUDE.md"), "@NOTES.md\n");
    w(&ws.join("sub/NOTES.md"), "SUBNOTES\n");
    let (t, err) = tool(&e.app, &access, "agent_context", json!({"path":"sub"})).await;
    assert!(!err && t.contains("=== sub/NOTES.md ===\nSUBNOTES"), "{t}");
    assert!(
        !t.contains("=== sub/CLAUDE.md"),
        "a file that only imports is not shown: {t}"
    );
}

#[tokio::test]
async fn unknown_arguments_are_refused() {
    let e = setup();
    let (_, access, _) = connect(&e, 0).await;
    let (t, err) = tool(
        &e.app,
        &access,
        "read_file",
        json!({"path":"src/lib.rs","start":1,"end":2}),
    )
    .await;
    assert!(
        err && t.contains("unknown argument 'end'") && t.contains("limit"),
        "{t}"
    );
    let (t, err) = tool(&e.app, &access, "server_info", json!({"x":1})).await;
    assert!(err && t.contains("takes: nothing"), "{t}");
}

#[tokio::test]
async fn apply_patch_flow() {
    let e = setup();
    let (_, access, _) = connect(&e, 0).await;
    let (t, _) = tool(&e.app, &access, "read_file", json!({"path":"src/lib.rs"})).await;
    let sha = t.split("sha256=").nth(1).unwrap()[..12].to_string();

    let patch = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n\
@@ -1,3 +1,3 @@\n pub fn hello() -> &'static str {\n-    \"hello\"\n+    \"xin chao\"\n }\n\
diff --git a/src/new.rs b/src/new.rs\nnew file mode 100644\n--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1,2 @@\n+// new\n+pub fn n() {}\n";
    let (t, err) = tool(
        &e.app,
        &access,
        "apply_patch",
        json!({"patch": patch, "dry_run": true}),
    )
    .await;
    assert!(!err && t.contains("would apply 2"), "{t}");
    assert!(std::fs::read_to_string(e.ws.join("src/lib.rs"))
        .unwrap()
        .contains("\"hello\""));

    // Stale hash: refused, nothing written.
    let (t, err) = tool(
        &e.app,
        &access,
        "apply_patch",
        json!({"patch": patch, "expect_sha256": {"src/lib.rs": "deadbeefdead"}}),
    )
    .await;
    assert!(err && t.contains("changed since"), "{t}");
    assert!(!e.ws.join("src/new.rs").exists());

    let (t, err) = tool(
        &e.app,
        &access,
        "apply_patch",
        json!({"patch": patch, "expect_sha256": {"src/lib.rs": sha}}),
    )
    .await;
    assert!(
        !err && t.contains("M src/lib.rs +1 -1") && t.contains("A src/new.rs +2 -0"),
        "{t}"
    );
    assert!(std::fs::read_to_string(e.ws.join("src/lib.rs"))
        .unwrap()
        .contains("xin chao"));
    assert_eq!(
        std::fs::read_to_string(e.ws.join("src/new.rs")).unwrap(),
        "// new\npub fn n() {}\n"
    );

    // Second file conflicts: the first is not written either.
    let bad = "--- a/src/new.rs\n+++ b/src/new.rs\n@@ -1 +1 @@\n-// new\n+// changed\n\
--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2 +2 @@\n-    \"hello\"\n+    \"bye\"\n";
    let (t, err) = tool(&e.app, &access, "apply_patch", json!({"patch": bad})).await;
    assert!(err && t.contains("does not match"), "{t}");
    assert!(std::fs::read_to_string(e.ws.join("src/new.rs"))
        .unwrap()
        .starts_with("// new"));

    // Secrets stay out of reach.
    let env = "--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-SECRET=topsecret\n+SECRET=x\n";
    let (_, err) = tool(&e.app, &access, "apply_patch", json!({"patch": env})).await;
    assert!(err);

    // Delete.
    let del = "--- a/src/new.rs\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-// new\n-pub fn n() {}\n";
    let (t, err) = tool(&e.app, &access, "apply_patch", json!({"patch": del})).await;
    assert!(!err && t.contains("D src/new.rs"), "{t}");
    assert!(!e.ws.join("src/new.rs").exists());

    let (t, _) = tool(
        &e.app,
        &access,
        "file_info",
        json!({"paths":["src/lib.rs", ".env", "nope", "src"]}),
    )
    .await;
    assert!(
        t.contains("src/lib.rs")
            && t.contains("denied")
            && t.contains("missing      nope")
            && t.contains("dir ")
            && t.contains("src/"),
        "{t}"
    );
}

#[tokio::test]
async fn renames_and_file_ops() {
    let e = setup();
    let (_, access, _) = connect(&e, 0).await;
    let read = |p: &str| std::fs::read_to_string(e.ws.join(p)).unwrap();
    std::fs::create_dir_all(e.ws.join("old/deep")).unwrap();
    std::fs::write(e.ws.join("old/deep/a.txt"), "one\ntwo\nthree\n").unwrap();
    std::fs::write(e.ws.join("b.txt"), "bee\n").unwrap();

    // apply_patch: a pure rename (as git diff -M writes it) plus a rename with
    // changes, in one all-or-nothing patch. The emptied directories go.
    let patch = "diff --git a/old/deep/a.txt b/new/a.txt\nsimilarity index 100%\n\
rename from old/deep/a.txt\nrename to new/a.txt\n\
diff --git a/b.txt b/c.txt\nsimilarity index 50%\nrename from b.txt\nrename to c.txt\n\
index 1..2 100644\n--- a/b.txt\n+++ b/c.txt\n@@ -1 +1 @@\n-bee\n+sea\n";
    let (t, err) = tool(&e.app, &access, "apply_patch", json!({"patch": patch})).await;
    assert!(!err, "{t}");
    assert!(t.contains("R old/deep/a.txt -> new/a.txt +0 -0"), "{t}");
    assert!(t.contains("R b.txt -> c.txt +1 -1 sha256="), "{t}");
    assert_eq!(read("new/a.txt"), "one\ntwo\nthree\n");
    assert_eq!(read("c.txt"), "sea\n");
    assert!(!e.ws.join("b.txt").exists() && !e.ws.join("old").exists());

    // A rename onto an existing file, or a stale hash, writes nothing; a
    // failing later file rolls the rename back.
    let onto = "rename from c.txt\nrename to new/a.txt\n";
    let (t, err) = tool(&e.app, &access, "apply_patch", json!({"patch": onto})).await;
    assert!(err && t.contains("already exists"), "{t}");
    let stale = "rename from c.txt\nrename to d.txt\n";
    let (t, err) = tool(
        &e.app,
        &access,
        "apply_patch",
        json!({"patch": stale, "expect_sha256": {"c.txt": "deadbeefdead"}}),
    )
    .await;
    assert!(err && t.contains("changed since"), "{t}");
    let partial = "rename from c.txt\nrename to d.txt\n\
--- a/new/a.txt\n+++ b/new/a.txt\n@@ -1 +1 @@\n-nope\n+x\n";
    let (t, err) = tool(&e.app, &access, "apply_patch", json!({"patch": partial})).await;
    assert!(err && t.contains("does not match"), "{t}");
    assert!(e.ws.join("c.txt").exists() && !e.ws.join("d.txt").exists());
    let secret = "rename from c.txt\nrename to .env.new\n";
    let (_, err) = tool(&e.app, &access, "apply_patch", json!({"patch": secret})).await;
    assert!(err);
    let secret = "rename from .env\nrename to env.txt\n";
    let (_, err) = tool(&e.app, &access, "apply_patch", json!({"patch": secret})).await;
    assert!(err && !e.ws.join("env.txt").exists());

    // file_op: move a dir (new parents created), copy, delete, mkdir.
    let op = |args: Value| tool(&e.app, &access, "file_op", args);
    let (t, err) = op(json!({"action":"move","path":"new","to":"lib/moved"})).await;
    assert!(
        !err && t.contains("moved new/ -> lib/moved (1 files)"),
        "{t}"
    );
    assert_eq!(read("lib/moved/a.txt"), "one\ntwo\nthree\n");
    let (t, err) = op(json!({"action":"copy","path":"lib/moved","to":"lib/copy"})).await;
    assert!(
        !err && t.contains("copied lib/moved/ -> lib/copy/ (1 files"),
        "{t}"
    );
    assert_eq!(read("lib/copy/a.txt"), "one\ntwo\nthree\n");
    let (t, err) = op(json!({"action":"copy","path":"c.txt","to":"lib/copy/a.txt"})).await;
    assert!(err && t.contains("already exists"), "{t}");
    let (t, err) =
        op(json!({"action":"copy","path":"c.txt","to":"lib/copy/a.txt","overwrite":true})).await;
    assert!(!err, "{t}");
    assert_eq!(read("lib/copy/a.txt"), "sea\n");
    let (t, err) =
        op(json!({"action":"move","path":"lib/moved","to":"lib/copy","overwrite":true})).await;
    assert!(err && t.contains("files only"), "{t}");
    let (t, err) = op(json!({"action":"move","path":"lib","to":"lib/inner"})).await;
    assert!(err && t.contains("inside itself"), "{t}");
    let (t, err) = op(json!({"action":"delete","path":"lib/copy"})).await;
    assert!(err && t.contains("recursive=true"), "{t}");
    let (t, err) = op(json!({"action":"delete","path":"lib/copy","recursive":true})).await;
    assert!(!err && t.contains("deleted lib/copy/"), "{t}");
    assert!(!e.ws.join("lib/copy").exists());
    let (t, err) = op(json!({"action":"mkdir","path":"empty/dir"})).await;
    assert!(!err && t.contains("created empty/dir/"), "{t}");
    assert!(e.ws.join("empty/dir").is_dir());
    let (t, err) = op(json!({"action":"delete","path":"empty/dir"})).await;
    assert!(!err && t.contains("deleted empty/dir/"), "{t}");

    // A symlink is moved or deleted as itself, never its target.
    std::os::unix::fs::symlink(e.ws.join("c.txt"), e.ws.join("link")).unwrap();
    let (t, err) = op(json!({"action":"delete","path":"link"})).await;
    assert!(!err && t.contains("symlink"), "{t}");
    assert!(e.ws.join("c.txt").exists());

    // Secrets, trees holding them, roots and paths outside stay out of reach.
    std::fs::create_dir_all(e.ws.join("proj")).unwrap();
    std::fs::write(e.ws.join("proj/.env"), "K=v\n").unwrap();
    std::fs::write(e.ws.join("proj/main.rs"), "fn main() {}\n").unwrap();
    for args in [
        json!({"action":"delete","path":".env"}),
        json!({"action":"move","path":".env","to":"x.txt"}),
        json!({"action":"copy","path":"c.txt","to":".env.local"}),
        json!({"action":"delete","path":"proj","recursive":true}),
        json!({"action":"move","path":"proj","to":"proj2"}),
        json!({"action":"copy","path":"proj","to":"proj2"}),
        json!({"action":"delete","path":".","recursive":true}),
        json!({"action":"delete","path":e.ws,"recursive":true}),
        json!({"action":"move","path":"c.txt","to":"../outside2.txt"}),
        json!({"action":"move","path":"../outside.txt","to":"in.txt"}),
    ] {
        let (t, err) = op(args.clone()).await;
        assert!(err, "{args} -> {t}");
    }
    assert!(e.ws.join("proj/.env").exists() && e.ws.join(".env").exists());
    assert!(!e.ws.join("proj2").exists() && !e.ws.join("x.txt").exists());
}

async fn authorize_page(e: &Env, client_id: &str, redirect: &str) -> (StatusCode, String) {
    let q = form(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("code_challenge", &sha256_b64("x".repeat(43).as_str())),
        ("code_challenge_method", "S256"),
        ("state", "s"),
    ]);
    let (s, _, html) = send(
        &e.app,
        req("GET", &format!("/authorize?{q}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    (s, html)
}

async fn register(e: &Env, redirect: &str) -> StatusCode {
    send(
        &e.app,
        req("POST", "/register")
            .header("content-type", "application/json")
            .body(Body::from(json!({"redirect_uris":[redirect]}).to_string()))
            .unwrap(),
    )
    .await
    .0
}

#[tokio::test]
async fn redirect_allowlist_and_cimd() {
    let e = setup();
    let (_, _, meta) = send(
        &e.app,
        req("GET", "/.well-known/oauth-authorization-server")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(meta.contains("\"client_id_metadata_document_supported\":true"));
    // Loopback (CLI/IDE agents) is allowed by default; foreign web apps are not.
    assert_eq!(
        register(&e, "http://127.0.0.1:5555/callback").await,
        StatusCode::CREATED
    );
    assert_eq!(
        register(&e, "https://evil.example/cb").await,
        StatusCode::BAD_REQUEST
    );
    // CIMD client ids (Claude Code's) work with a loopback redirect.
    let (s, html) = authorize_page(
        &e,
        "https://claude.ai/oauth/claude-code-client-metadata",
        "http://localhost:4321/callback",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.contains("local app") && html.contains("localhost:4321"),
        "{html}"
    );
    // Opening the consent page stores nothing: only an approval does.
    let state = std::fs::read_to_string(e.data.join("state.json")).unwrap_or_default();
    assert!(!state.contains("claude-code-client-metadata"), "{state}");
    // A PKCE challenge must be base64url.
    let q = form(&[
        ("response_type", "code"),
        (
            "client_id",
            "https://claude.ai/oauth/claude-code-client-metadata",
        ),
        ("redirect_uri", "http://localhost:4321/callback"),
        ("code_challenge", &"!".repeat(43)),
        ("code_challenge_method", "S256"),
    ]);
    let (s, h, _) = send(
        &e.app,
        req("GET", &format!("/authorize?{q}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h["location"].to_str().unwrap().contains("invalid_request"));
    let (_, html) =
        authorize_page(&e, "https://evil.example/cimd", "https://evil.example/cb").await;
    assert!(html.contains("not allowed"), "{html}");

    let e = setup_with("[oauth]\nallow_loopback_redirects = false\n");
    assert_eq!(
        register(&e, "http://127.0.0.1:5555/callback").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(register(&e, REDIRECT).await, StatusCode::CREATED);
}

async fn mcp_raw(
    e: &Env,
    token: &str,
    sid: Option<&str>,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut r = req("POST", "/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(s) = sid {
        r = r.header("mcp-session-id", s);
    }
    send(&e.app, r.body(Body::from(body.to_string())).unwrap()).await
}

async fn stool(e: &Env, token: &str, sid: &str, name: &str, args: Value) -> (String, bool) {
    let (s, _, b) = mcp_raw(
        e,
        token,
        Some(sid),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    (
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        v["result"]["isError"].as_bool().unwrap_or(false),
    )
}

/// A new session that has picked the only granted workspace.
async fn init(e: &Env, token: &str) -> String {
    let (sid, body) = init_bare(e, token).await;
    pick_only(&e.app, token, &sid, &body).await;
    sid
}

/// A new session, nothing picked; returns (session id, initialize body).
async fn init_bare(e: &Env, token: &str) -> (String, String) {
    let (s, h, b) = mcp_raw(
        e,
        token,
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"claude-code"}}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let sid = h
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    (sid, b)
}

#[tokio::test]
async fn session_memory_flow() {
    let e = setup();
    let (_, a1, _) = connect(&e, 0).await;
    let (_, a2, _) = connect(&e, 1).await;

    // Session 1: a write is recorded automatically, then the agent saves a note.
    let s1 = init(&e, &a1).await;
    let (t, _) = stool(&e, &a1, &s1, "session_memory", json!({})).await;
    assert!(t.starts_with("No earlier sessions"), "{t}");
    let (_, err) = stool(
        &e,
        &a1,
        &s1,
        "edit_file",
        json!({"path":"src/lib.rs","edits":[{"old_string":"hello\"","new_string":"hi\""}]}),
    )
    .await;
    assert!(!err);
    let (t, err) = stool(
        &e,
        &a1,
        &s1,
        "session_memory",
        json!({"action":"save","title":"Greeting change","summary":"Changed hello to hi. api_key: sk-ant-abcdefghijklmnopqrstuvwxyz","open":["add a test"]}),
    )
    .await;
    assert!(!err && t.contains("#1"), "{t}");

    // Session 2 of the same client sees it compactly; another client does not.
    let s2 = init(&e, &a1).await;
    assert_ne!(s1, s2);
    let (t, _) = stool(&e, &a1, &s2, "session_memory", json!({})).await;
    assert!(
        t.contains("#1 ") && t.contains("Greeting change") && t.contains("1 files changed"),
        "{t}"
    );
    assert!(t.contains("#1 add a test"), "{t}");
    let (t, _) = stool(
        &e,
        &a1,
        &s2,
        "session_memory",
        json!({"action":"get","id":1}),
    )
    .await;
    assert!(t.contains("changed via tools: src/lib.rs"), "{t}");
    assert!(!t.contains("sk-ant-abc"), "secret stored: {t}");

    let s3 = init(&e, &a2).await;
    let (t, _) = stool(&e, &a2, &s3, "session_memory", json!({})).await;
    assert!(t.starts_with("No earlier sessions"), "{t}");
    let (t, err) = stool(
        &e,
        &a2,
        &s3,
        "session_memory",
        json!({"action":"get","id":1}),
    )
    .await;
    assert!(err && t.contains("no session #1"), "{t}");

    // A session id cannot be used by another client.
    let (s, _, _) = mcp_raw(
        &e,
        &a2,
        Some(&s1),
        json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Stored privately, without the secret.
    let dir = e.data.join("memory");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let files: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
    assert_eq!(files.len(), 1);
    let meta = files[0].metadata().unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let raw = std::fs::read_to_string(files[0].path()).unwrap();
    assert!(
        !raw.contains("sk-ant-abc") && !raw.contains("\"hi\""),
        "{raw}"
    );

    // Memory files are not reachable through file tools.
    let (t, err) = stool(
        &e,
        &a1,
        &s2,
        "read_file",
        json!({"path": files[0].path().to_str().unwrap()}),
    )
    .await;
    assert!(err, "{t}");

    // DELETE ends the session; forget clears the book.
    let (s, _, _) = send(
        &e.app,
        req("DELETE", "/mcp")
            .header("authorization", format!("Bearer {a1}"))
            .header("mcp-session-id", &s2)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (t, _) = stool(
        &e,
        &a1,
        &s1,
        "session_memory",
        json!({"action":"forget","all":true}),
    )
    .await;
    assert!(t.contains("forgot 1"), "{t}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[tokio::test]
async fn special_files_and_modes() {
    use std::os::unix::fs::PermissionsExt;
    let e = setup();
    let (_, access, _) = connect(&e, 0).await;
    // A FIFO must be refused at once, not block the call forever.
    let fifo = std::ffi::CString::new(e.ws.join("pipe").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let read = tool(&e.app, &access, "read_file", json!({"path":"pipe"}));
    let (txt, err) = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .expect("read_file on a FIFO must not hang");
    assert!(err && txt.contains("not a regular file"), "{txt}");
    // Rewriting a file never keeps setuid/setgid bits.
    let f = e.ws.join("tool.sh");
    std::fs::write(&f, "echo hi\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o6755)).unwrap();
    let (txt, err) = tool(
        &e.app,
        &access,
        "write_file",
        json!({"path":"tool.sh","content":"echo bye\n","overwrite":true}),
    )
    .await;
    assert!(!err, "{txt}");
    let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);
    // Nor does a copy; and a FIFO is not copied (that would block).
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o6755)).unwrap();
    let (txt, err) = tool(
        &e.app,
        &access,
        "file_op",
        json!({"action":"copy","path":"tool.sh","to":"tool2.sh"}),
    )
    .await;
    assert!(!err, "{txt}");
    let mode = std::fs::metadata(e.ws.join("tool2.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o755);
    let (txt, err) = tool(
        &e.app,
        &access,
        "file_op",
        json!({"action":"copy","path":"pipe","to":"pipe2"}),
    )
    .await;
    assert!(err && txt.contains("not a regular file"), "{txt}");
}

/// Is a process gone (or only a zombie waiting to be reaped)?
fn gone(pid: &str) -> bool {
    let out = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid.trim()])
        .output()
        .unwrap();
    let stat = String::from_utf8_lossy(&out.stdout);
    stat.trim().is_empty() || stat.trim().starts_with('Z')
}

async fn wait_gone(pid: &str) -> bool {
    for _ in 0..50 {
        if gone(pid) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn commands_leave_nothing_behind() {
    if workbench_mcp::policy::command::which("sh").is_none() {
        return;
    }
    let e = setup_with("[[command]]\nprogram = \"sh\"\n");
    let (_, access, _) = connect(&e, 0).await;
    // A background grandchild dies with its command.
    let (txt, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sh","args":["-c","sleep 300 & echo $!"]}),
    )
    .await;
    assert!(!err, "{txt}");
    let pid = txt.lines().last().unwrap().to_string();
    assert!(wait_gone(&pid).await, "grandchild {pid} survived");

    // A dropped request (a proxy's time limit, a client gone) leaves the
    // command running; stop=true ends its whole group.
    let pidfile = e.ws.join("pid");
    let call = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sh","args":["-c","sleep 300 & echo $! > pid; wait"]}),
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(800), call)
            .await
            .is_err()
    );
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(!gone(&pid), "a dropped request must not kill the command");
    let (txt, err) = tool(
        &e.app,
        &access,
        "read_output",
        json!({"id": 2, "stop": true}),
    )
    .await;
    assert!(err && txt.contains("(stopped,"), "{txt}");
    assert!(
        wait_gone(&pid).await,
        "stopped command's child {pid} survived"
    );

    // Limits: no core dumps, a file-size cap and a lower CPU priority.
    let (txt, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sh","args":["-c","ulimit -c; ulimit -f; ps -o nice= -p $$"]}),
    )
    .await;
    assert!(!err, "{txt}");
    let lines: Vec<&str> = txt.lines().skip(1).collect();
    assert_eq!(lines[0], "0", "{txt}");
    // Blocks of 512 or 1024 bytes, depending on the shell.
    let blocks: u64 = lines[1].parse().unwrap();
    let cap = 16384u64 * 1024 * 1024;
    assert!([cap / 512, cap / 1024].contains(&blocks), "{txt}");
    assert_eq!(lines[2].trim(), "10", "{txt}");
}

#[tokio::test]
async fn two_projects_are_equal() {
    let e = setup_full(
        "[[workspace]]\nname = \"w\"\nmode = \"read_write\"\n\
         projects = [\"{WS}\", \"{TMP}/two\"]\n",
        "",
    );
    let two = e.ws.parent().unwrap().join("two");
    std::fs::create_dir_all(two.join("src")).unwrap();
    std::fs::write(two.join("src/lib.rs"), "pub fn hello2() {}\n").unwrap();
    std::fs::write(two.join("notes.md"), "# Notes\n").unwrap();
    let (_, access, _) = connect(&e, 0).await;

    // Listings and searches with no path cover every project, shown alike,
    // as paths from the folder holding both.
    let (txt, err) = tool(&e.app, &access, "list_dir", json!({"depth": 1})).await;
    assert!(
        !err && txt.contains("ws/\n") && txt.contains("two/\n"),
        "{txt}"
    );
    let (txt, err) = tool(&e.app, &access, "search", json!({"pattern":"fn hello"})).await;
    assert!(!err, "{txt}");
    assert!(
        txt.contains("ws/src/lib.rs") && txt.contains("two/src/lib.rs"),
        "{txt}"
    );
    let (txt, _) = tool(&e.app, &access, "find_files", json!({"glob":"**/*.md"})).await;
    assert_eq!(txt.trim(), "two/notes.md");
    let (txt, _) = tool(&e.app, &access, "outline", json!({"glob":"*.rs"})).await;
    assert!(
        txt.contains("ws/src/lib.rs") && txt.contains("two/src/lib.rs"),
        "{txt}"
    );

    // Paths start at that folder; one outside every project names them.
    let (txt, err) = tool(&e.app, &access, "read_file", json!({"path":"src/lib.rs"})).await;
    assert!(err && txt.contains("ws/, two/"), "{txt}");
    let (txt, err) = tool(
        &e.app,
        &access,
        "read_file",
        json!({"path":"two/src/lib.rs"}),
    )
    .await;
    assert!(!err && txt.contains("hello2"), "{txt}");
    let abs = two.join("notes.md");
    let (txt, err) = tool(
        &e.app,
        &access,
        "edit_file",
        json!({"path":abs,"old_string":"# Notes","new_string":"# Notes 2"}),
    )
    .await;
    assert!(!err && txt.contains("two/notes.md"), "{txt}");
    let (txt, _) = tool(&e.app, &access, "server_info", json!({})).await;
    let base = std::fs::canonicalize(e.ws.parent().unwrap()).unwrap();
    assert!(
        txt.contains(&format!("  in {}\n  ws/", base.display()))
            && txt.contains("  two/\n")
            && !txt.contains('*'),
        "{txt}"
    );
}

fn job_id(txt: &str) -> u64 {
    txt.split("id=")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no job id in {txt}"))
}

#[tokio::test]
async fn each_session_works_in_one_workspace() {
    let e = setup_full(
        "[[workspace]]\nname = \"main\"\nmode = \"read_write\"\nprojects = [\"{WS}\"]\n\
         [[workspace]]\nname = \"other\"\ndescription = \"Docs, read only\"\n\
         projects = [\"{TMP}/two\", \"{WS}\"]\n",
        "[[command]]\nprogram = \"sleep\"\nread_only = true\n",
    );
    let two = e.ws.parent().unwrap().join("two");
    std::fs::write(two.join("notes.md"), "# Two\n").unwrap();
    let abs = e.ws.join("src/lib.rs").canonicalize().unwrap();

    // One workspace granted: the session still picks it first, like any other.
    let (_, only_main, _) = connect_with(&e, 0, &[("ws_main", "on")]).await;
    let (sid, body) = init_bare(&e, &only_main).await;
    assert!(body.contains("1. use_workspace"), "{body}");
    let (txt, err) = stool(
        &e,
        &only_main,
        &sid,
        "read_file",
        json!({"path":"src/lib.rs"}),
    )
    .await;
    assert!(
        err && txt.contains("call use_workspace first") && txt.contains("main (read_write)"),
        "{txt}"
    );
    let (txt, err) = stool(
        &e,
        &only_main,
        &sid,
        "use_workspace",
        json!({"name":"main"}),
    )
    .await;
    assert!(!err && txt.starts_with("Using main"), "{txt}");
    let (txt, err) = stool(
        &e,
        &only_main,
        &sid,
        "read_file",
        json!({"path":"src/lib.rs"}),
    )
    .await;
    assert!(!err && txt.contains("hello"), "{txt}");
    let (txt, _) = tool(&e.app, &only_main, "server_info", json!({})).await;
    assert!(
        txt.starts_with("main (read_write)") && !txt.contains("other"),
        "{txt}"
    );
    let (txt, err) = tool(
        &e.app,
        &only_main,
        "read_file",
        json!({"path":"../two/notes.md"}),
    )
    .await;
    assert!(err && txt.contains("outside"), "{txt}");
    let outside = two.join("notes.md").canonicalize().unwrap();
    let (txt, err) = tool(
        &e.app,
        &only_main,
        "read_file",
        json!({"path": outside.to_string_lossy()}),
    )
    .await;
    assert!(err && txt.contains("outside"), "{txt}");
    let (txt, err) = tool(
        &e.app,
        &only_main,
        "read_file",
        json!({"path":"src/lib.rs"}),
    )
    .await;
    assert!(!err && txt.contains("hello"), "{txt}");

    // Two granted: the session picks one first, then stays in it.
    let (_, both, _) = connect_with(&e, 1, &[("ws_main", "on"), ("ws_other", "on")]).await;
    let (s, h, b) = mcp_raw(
        &e,
        &both,
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let instr = serde_json::from_str::<Value>(&b).unwrap()["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        instr.contains("use_workspace")
            && instr.contains("main (read_write)")
            && instr.contains("other (read_only): Docs, read only"),
        "{instr}"
    );
    let sid = h["mcp-session-id"].to_str().unwrap().to_string();
    let (txt, err) = stool(&e, &both, &sid, "read_file", json!({"path":"two/notes.md"})).await;
    assert!(err && txt.contains("call use_workspace first"), "{txt}");
    let (txt, err) = stool(&e, &both, &sid, "use_workspace", json!({"name":"other"})).await;
    assert!(!err && txt.starts_with("Using other (read_only)"), "{txt}");
    let (txt, err) = stool(&e, &both, &sid, "use_workspace", json!({"name":"main"})).await;
    assert!(err && txt.contains("cannot switch"), "{txt}");
    let (txt, err) = stool(&e, &both, &sid, "read_file", json!({"path":"two/notes.md"})).await;
    assert!(!err && txt.contains("# Two"), "{txt}");
    // The same folder can be a project of several workspaces.
    let (txt, err) = stool(
        &e,
        &both,
        &sid,
        "read_file",
        json!({"path":"ws/src/lib.rs"}),
    )
    .await;
    assert!(!err && txt.contains("hello"), "{txt}");
    let (txt, err) = stool(
        &e,
        &both,
        &sid,
        "write_file",
        json!({"path":"two/x.md","content":"x"}),
    )
    .await;
    assert!(err && txt.contains("read-only"), "{txt}");
    if workbench_mcp::policy::command::which("git").is_some() {
        let (txt, err) = stool(
            &e,
            &both,
            &sid,
            "run_command",
            json!({"program":"git","args":["add","."],"cwd":"two"}),
        )
        .await;
        assert!(err && txt.contains("needs a read_write workspace"), "{txt}");
    }

    // A new session of the same connector picks again.
    let sid2 = init(&e, &both).await;
    let (txt, err) = stool(&e, &both, &sid2, "use_workspace", json!({"name":"main"})).await;
    assert!(!err, "{txt}");
    let (txt, err) = stool(
        &e,
        &both,
        &sid2,
        "edit_file",
        json!({"path":"src/lib.rs","old_string":"\"hello\"","new_string":"\"hi\""}),
    )
    .await;
    assert!(!err, "{txt}");
    let (txt, err) = stool(
        &e,
        &both,
        &sid2,
        "run_command",
        json!({"program":"cat","args":[abs.to_string_lossy()]}),
    )
    .await;
    assert!(
        err && txt.contains("not allowed in this workspace"),
        "{txt}"
    );

    // Jobs belong to the connector and the workspace that started them.
    let (txt, _) = stool(
        &e,
        &both,
        &sid2,
        "run_command",
        json!({"program":"sleep","args":["1"],"wait_secs":0}),
    )
    .await;
    let id = job_id(&txt);
    let (txt, err) = tool(&e.app, &only_main, "read_output", json!({"id": id})).await;
    assert!(err && txt.contains("unknown"), "{txt}");
    let (txt, err) = stool(&e, &both, &sid, "read_output", json!({"id": id})).await;
    assert!(err && txt.contains("unknown"), "{txt}");
    let sid3 = init(&e, &both).await;
    stool(&e, &both, &sid3, "use_workspace", json!({"name":"main"})).await;
    let (txt, _) = stool(&e, &both, &sid3, "read_output", json!({"id": id})).await;
    assert!(txt.contains("(exit 0"), "{txt}");
}

#[tokio::test]
async fn config_changes_apply_without_restart() {
    let e = setup();
    let (_, access, _) = connect(&e, 0).await;
    std::fs::create_dir_all(e.ws.parent().unwrap().join("two")).unwrap();
    let mut doc = workbench_mcp::admin::ConfigDoc::open(&e.config).unwrap();
    doc.add_project("ws", &e.ws.parent().unwrap().join("two"), Some("second"))
        .unwrap();
    let echo = toml::from_str("program = \"echo\"\nread_only = true").unwrap();
    doc.add_command(Some("ws"), &echo).unwrap();
    doc.save().unwrap();
    // The server looks at the file at most once a second.
    let f = std::fs::File::options()
        .write(true)
        .open(&e.config)
        .unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (txt, _) = tool(&e.app, &access, "server_info", json!({})).await;
    assert!(
        txt.contains("  two/: second\n") && txt.contains("echo"),
        "{txt}"
    );
    let (txt, err) = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"echo","args":["hi"],"cwd":"ws"}),
    )
    .await;
    assert!(!err && txt.contains("hi"), "{txt}");

    // A broken edit keeps the running config.
    std::fs::write(&e.config, "not toml [").unwrap();
    let f = std::fs::File::options()
        .write(true)
        .open(&e.config)
        .unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(10))
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (txt, err) = tool(
        &e.app,
        &access,
        "read_file",
        json!({"path":"ws/src/lib.rs"}),
    )
    .await;
    assert!(!err, "{txt}");
}

#[tokio::test]
async fn a_dropped_connection_leaves_the_command_running() {
    let e = setup_with("[[command]]\nprogram = \"sh\"\n");
    let (_, access, _) = connect(&e, 0).await;
    // The client gives up (network gone) while the command runs.
    let call = tool(
        &e.app,
        &access,
        "run_command",
        json!({"program":"sh","args":["-c","sleep 1; echo finished"],"wait_secs":30}),
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), call)
            .await
            .is_err()
    );
    // Back online: find it again and read the result.
    let (txt, err) = tool(&e.app, &access, "read_output", json!({})).await;
    assert!(
        !err && txt.contains("sh -c") && txt.contains("running"),
        "{txt}"
    );
    let id = job_id(&txt);
    let (txt, err) = tool(
        &e.app,
        &access,
        "read_output",
        json!({"id": id, "wait_secs": 10}),
    )
    .await;
    assert!(
        !err && txt.contains("(exit 0") && txt.contains("finished"),
        "{txt}"
    );
}

/// Make the running server see the config file changed now.
async fn reload(e: &Env, step: u64) {
    let f = std::fs::File::options()
        .write(true)
        .open(&e.config)
        .unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5 * step))
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
}

#[tokio::test]
async fn project_and_workspace_lifecycle() {
    let e = setup_with("[[command]]\nprogram = \"sleep\"\nread_only = true\n");
    let two = e.ws.parent().unwrap().join("two");
    let (_, access, _) = connect(&e, 0).await;

    // Session 1 works in the one project, then the owner adds a second.
    let s1 = init(&e, &access).await;
    let (txt, err) = stool(
        &e,
        &access,
        &s1,
        "write_file",
        json!({"path":"src/a.rs","content":"// a\n"}),
    )
    .await;
    assert!(!err, "{txt}");
    let (txt, _) = stool(
        &e,
        &access,
        &s1,
        "run_command",
        json!({"program":"sleep","args":["30"],"wait_secs":0}),
    )
    .await;
    let job = job_id(&txt);
    let mut doc = workbench_mcp::admin::ConfigDoc::open(&e.config).unwrap();
    doc.add_project("ws", &two, None).unwrap();
    doc.save().unwrap();
    reload(&e, 1).await;

    // The running session hears about it once, on its next call.
    let (txt, err) = stool(&e, &access, &s1, "read_file", json!({"path":"ws/src/a.rs"})).await;
    assert!(!err, "{txt}");
    assert!(
        txt.starts_with("The owner changed this workspace's projects")
            && txt.contains(" added two/\n")
            && txt.contains("relative paths now start at")
            && txt.contains("// a"),
        "{txt}"
    );
    let (txt, _) = stool(&e, &access, &s1, "read_file", json!({"path":"ws/src/a.rs"})).await;
    assert!(!txt.contains("The owner changed"), "{txt}");

    // A later session sees the change at its pick, and old notes in today's paths.
    let (s2, _) = init_bare(&e, &access).await;
    let (txt, _) = stool(&e, &access, &s2, "use_workspace", json!({"name":"ws"})).await;
    assert!(
        txt.contains("Project changes since your last session here") && txt.contains(" added two/"),
        "{txt}"
    );
    let (txt, _) = stool(
        &e,
        &access,
        &s2,
        "session_memory",
        json!({"action":"get","id":1}),
    )
    .await;
    assert!(txt.contains("ws/src/a.rs"), "{txt}");

    // Removing the project its command runs in stops the command.
    let mut doc = workbench_mcp::admin::ConfigDoc::open(&e.config).unwrap();
    doc.remove_project("ws", &e.ws).unwrap();
    doc.save().unwrap();
    reload(&e, 2).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let (txt, _) = stool(&e, &access, &s1, "read_output", json!({"id": job})).await;
    assert!(txt.contains("no longer in a project"), "{txt}");
    assert!(txt.contains(" removed "), "{txt}");

    // A workspace removed and added again under its name is new: old grants
    // do not reach it.
    let mut doc = workbench_mcp::admin::ConfigDoc::open(&e.config).unwrap();
    doc.remove_workspace("ws").unwrap();
    doc.save().unwrap();
    reload(&e, 3).await;
    let hello = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
    let (st, _, _) = mcp_raw(&e, &access, None, hello.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let mut doc = workbench_mcp::admin::ConfigDoc::open(&e.config).unwrap();
    doc.add_workspace(
        "ws",
        Some(workbench_mcp::config::Mode::ReadWrite),
        None,
        std::slice::from_ref(&two),
    )
    .unwrap();
    doc.save().unwrap();
    reload(&e, 4).await;
    let (st, _, _) = mcp_raw(&e, &access, None, hello).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn project_folder_that_goes_and_comes_back_is_picked_up() {
    let e = setup();
    let late = e.ws.parent().unwrap().join("late");
    let away = e.ws.parent().unwrap().join("away");
    std::fs::create_dir(&late).unwrap();
    let (_, access, _) = connect(&e, 0).await;
    let s = init(&e, &access).await;
    let mut doc = workbench_mcp::admin::ConfigDoc::open(&e.config).unwrap();
    doc.add_project("ws", &late, None).unwrap();
    doc.save().unwrap();
    reload(&e, 1).await;
    let (txt, _) = stool(&e, &access, &s, "list_dir", json!({"depth":1})).await;
    assert!(txt.contains(" added "), "{txt}");

    // Unmounted: left out without a config edit, then back when it returns.
    std::fs::rename(&late, &away).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (txt, _) = stool(&e, &access, &s, "list_dir", json!({"depth":1})).await;
    assert!(
        txt.contains(" removed ") && txt.contains("/late\n"),
        "{txt}"
    );
    std::fs::rename(&away, &late).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (txt, _) = stool(&e, &access, &s, "list_dir", json!({"depth":1})).await;
    assert!(txt.contains(" added "), "{txt}");
}

#[tokio::test]
async fn connector_workspaces_change_without_reconnecting() {
    let e = setup_full(
        "[[workspace]]\nname = \"main\"\nmode = \"read_write\"\nprojects = [\"{WS}\"]\n\
         [[workspace]]\nname = \"other\"\nprojects = [\"{TMP}/two\"]\n",
        "[[command]]\nprogram = \"sleep\"\nread_only = true\n",
    );
    let hist: Value =
        serde_json::from_str(&std::fs::read_to_string(e.data.join("projects.json")).unwrap())
            .unwrap();
    let key = |n: &str| format!("{n}@{}", hist[n]["id"].as_str().unwrap());
    let (_, access, _) = connect_with(&e, 0, &[("ws_main", "on")]).await;
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(e.data.join("state.json")).unwrap()).unwrap();
    let cid = state["refresh"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()["family"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(cid.len(), 8, "{cid}");
    let s1 = init(&e, &access).await;
    let (txt, _) = stool(
        &e,
        &access,
        &s1,
        "run_command",
        json!({"program":"sleep","args":["30"],"wait_secs":0}),
    )
    .await;
    let job = job_id(&txt);
    let grant = |keys: &[&str]| {
        let keys: Vec<String> = keys.iter().map(|n| key(n)).collect();
        workbench_mcp::server::queue_connector_change(
            &e.data,
            &format!("grant {cid} {}", keys.join(" ")),
        )
        .unwrap();
    };

    // Add "other": a new session can pick it with the same token.
    grant(&["main", "other"]);
    let (s2, body) = init_bare(&e, &access).await;
    assert!(body.contains("other (read_only)"), "{body}");
    let (txt, err) = stool(&e, &access, &s2, "use_workspace", json!({"name":"other"})).await;
    assert!(!err, "{txt}");

    // Remove "main": its session and its command stop at once.
    grant(&["other"]);
    let (txt, err) = stool(&e, &access, &s1, "read_file", json!({"path":"src/lib.rs"})).await;
    assert!(err && txt.contains("call use_workspace first"), "{txt}");
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    grant(&["main"]);
    let s3 = init(&e, &access).await;
    let (txt, _) = stool(&e, &access, &s3, "read_output", json!({"id": job})).await;
    assert!(txt.contains("no longer has this workspace"), "{txt}");
}

/// Bytes an agent reads for a typical session on this repo:
/// `cargo test --test e2e token_report -- --ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn token_report() {
    let repo = env!("CARGO_MANIFEST_DIR");
    let e = setup_full(
        &format!(
            "[[workspace]]\nname = \"repo\"\nmode = \"read_write\"\nprojects = [\"{repo}\"]\n"
        ),
        "",
    );
    let (_, access, _) = connect(&e, 0).await;
    let init = rpc(&e.app, &access, "initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"claude-code","version":"1"}})).await;
    let list = rpc(&e.app, &access, "tools/list", json!({})).await;
    let mut total = 0;
    let mut row = |what: &str, n: usize| {
        total += n;
        eprintln!("{what:<34}{n:>7}");
    };
    row("initialize", init["result"].to_string().len());
    row("tools/list", list["result"].to_string().len());
    let sid = init_bare(&e, &access).await.0;
    for (name, args) in [
        ("use_workspace", json!({"name":"repo"})),
        ("agent_context", json!({})),
        ("session_memory", json!({"action":"recall"})),
        ("server_info", json!({})),
        ("list_dir", json!({"depth":2})),
        ("outline", json!({"path":"src/oauth"})),
        ("search", json!({"pattern":"fn family_grant","path":"src"})),
        ("find_files", json!({"glob":"**/*.md"})),
        (
            "read_file",
            json!({"path":"src/mcp.rs","offset":1,"limit":60}),
        ),
        ("file_info", json!({"paths":["src/mcp.rs"]})),
    ] {
        let (txt, _) = stool(&e, &access, &sid, name, args.clone()).await;
        if std::env::var_os("SHOW").is_some() {
            eprintln!("--- {name}\n{txt}");
        }
        row(
            &format!("{name} {args}")
                .chars()
                .take(33)
                .collect::<String>(),
            txt.len(),
        );
    }
    eprintln!("{:<34}{total:>7}", "total");
}
