//! `run_command` and `read_output`.
//!
//! Commands run without a shell, from an allowlist, with a clean environment,
//! stdin closed, in their own process group (killed as a group on timeout),
//! with captured output capped in memory. Long output is shown as head + tail;
//! the full capture is kept for paging with `read_output`.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{ToolError, ToolResult};
use crate::policy::path::Intent;
use crate::server::AppState;
use crate::util::{ceil_boundary, floor_boundary};

pub struct Captured {
    pub id: u64,
    pub stdout: String,
    pub stderr: String,
}

pub struct OutputStore {
    inner: Mutex<(u64, VecDeque<Captured>)>,
    cap: usize,
}

impl OutputStore {
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Mutex::new((0, VecDeque::new())),
            cap: cap.max(1),
        }
    }

    fn put(&self, stdout: String, stderr: String) -> u64 {
        let mut g = crate::util::lock(&self.inner);
        g.0 += 1;
        let id = g.0;
        g.1.push_back(Captured { id, stdout, stderr });
        while g.1.len() > self.cap {
            g.1.pop_front();
        }
        id
    }

    /// A slice of a stored stream: (text, actual start offset, total bytes).
    fn get(
        &self,
        id: u64,
        stderr: bool,
        offset: usize,
        limit: usize,
    ) -> Option<(String, usize, usize)> {
        let g = crate::util::lock(&self.inner);
        let c = g.1.iter().find(|c| c.id == id)?;
        let s = if stderr { &c.stderr } else { &c.stdout };
        let start = ceil_boundary(s, offset.min(s.len()));
        let end = floor_boundary(s, start.saturating_add(limit).min(s.len()));
        Some((s[start..end].to_string(), start, s.len()))
    }
}

#[derive(Deserialize)]
pub struct RunArgs {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

async fn read_capped<R: AsyncRead + Unpin>(mut r: R, cap: usize) -> (Vec<u8>, usize) {
    let mut buf = Vec::new();
    let mut total = 0usize;
    let mut chunk = [0u8; 16384];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total += n;
                if buf.len() < cap {
                    let take = n.min(cap - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    (buf, total)
}

pub async fn run_command(app: &AppState, a: RunArgs) -> ToolResult {
    let mode = app.cfg.server.mode;
    let rule = app
        .policy
        .check(mode, &a.program, &a.args)
        .map_err(ToolError::msg)?
        .clone();
    let cwd = app
        .guard
        .resolve(a.cwd.as_deref().unwrap_or("."), Intent::Existing)?;
    if !cwd.abs.is_dir() {
        return Err(ToolError::msg("cwd is not a directory"));
    }
    for arg in &a.args {
        if let Err(e) = app.guard.check_arg_path(&cwd.abs, arg) {
            return Err(ToolError::msg(format!("argument '{arg}': {e}")));
        }
    }
    let lim = &app.cfg.limits;
    let timeout = a
        .timeout_secs
        .or(rule.rule.timeout_secs)
        .unwrap_or(lim.command_timeout_secs)
        .clamp(1, lim.max_command_timeout_secs);

    let _permit = match app.cmd_sem.try_acquire() {
        Ok(p) => p,
        Err(_) => return Err(ToolError::msg("too many commands running; retry shortly")),
    };

    let mut cmd = tokio::process::Command::new(&rule.exe);
    cmd.args(&a.args)
        .current_dir(&cwd.abs)
        .env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
        )
        .env(
            "HOME",
            std::env::var_os("HOME").unwrap_or_else(|| "/".into()),
        )
        .env("LANG", "C.UTF-8")
        .env("TERM", "dumb")
        .env("NO_COLOR", "1")
        .env("CLICOLOR", "0")
        .env("CARGO_TERM_COLOR", "never")
        .env("GIT_PAGER", "cat")
        .env("PAGER", "cat")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_EDITOR", "true")
        .env("EDITOR", "true");
    for k in &rule.rule.pass_env {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    for (k, v) in &rule.rule.env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);

    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| ToolError::msg(format!("spawn failed: {e}")))?;
    let pid = child.id();
    let cap = lim.capture_bytes;
    let out_task = tokio::spawn(read_capped(child.stdout.take().unwrap(), cap));
    let err_task = tokio::spawn(read_capped(child.stderr.take().unwrap(), cap));

    // The child leads its own process group: killing the group also ends
    // grandchildren (a forked server, a stray watcher), on timeout and after a
    // normal exit alike, so nothing the agent started outlives its command.
    let kill_group = || {
        if let Some(pgid) = pid.and_then(|p| i32::try_from(p).ok()) {
            // SAFETY: plain syscall on a process group id this call created.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    };
    let status =
        if let Ok(s) = tokio::time::timeout(Duration::from_secs(timeout), child.wait()).await {
            kill_group();
            Some(s.map_err(ToolError::io)?)
        } else {
            kill_group();
            let _ = child.kill().await;
            None
        };
    // Grandchildren may keep pipes open; don't wait forever for EOF.
    let grace = Duration::from_secs(2);
    let (out, out_total) = tokio::time::timeout(grace, out_task)
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .unwrap_or_default();
    let (err, err_total) = tokio::time::timeout(grace, err_task)
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .unwrap_or_default();
    let elapsed = started.elapsed().as_secs_f64();

    let stdout = String::from_utf8_lossy(&out).into_owned();
    let stderr = String::from_utf8_lossy(&err).into_owned();
    let status_txt = match &status {
        Some(s) => match s.code() {
            Some(c) => format!("exit {c}"),
            None => "killed by signal".into(),
        },
        None => format!("TIMED OUT after {timeout}s, killed"),
    };
    let mut header = format!(
        "$ {} {} ({status_txt}, {elapsed:.2}s)\n",
        a.program,
        shell_quote(&a.args)
    );
    if out_total > out.len() || err_total > err.len() {
        let _ = writeln!(
            header,
            "[capture capped at {} per stream; {} stdout / {} stderr bytes produced]",
            crate::util::human_size(cap as u64),
            out_total,
            err_total
        );
    }

    let budget = lim.max_output_chars.saturating_sub(header.len() + 200);
    let need_store = stdout.len() + stderr.len() > budget;
    let id = if need_store {
        Some(app.outputs.put(stdout.clone(), stderr.clone()))
    } else {
        None
    };
    let (out_budget, err_budget) = if stderr.is_empty() {
        (budget, 0)
    } else if stdout.is_empty() {
        (0, budget)
    } else {
        let e = (budget / 3).max(budget.saturating_sub(stdout.len()));
        (budget - e.min(budget), e.min(budget))
    };
    let mut text = header;
    if !stdout.is_empty() {
        text.push_str(&view(&stdout, out_budget, id, "stdout"));
    }
    if !stderr.is_empty() {
        if !stdout.is_empty() {
            text.push_str("\n--- stderr ---\n");
        }
        text.push_str(&view(&stderr, err_budget, id, "stderr"));
    }
    if stdout.is_empty() && stderr.is_empty() {
        text.push_str("(no output)\n");
    }
    let ok = status.is_some_and(|s| s.success());
    if ok {
        Ok(text)
    } else {
        Err(ToolError::Output(text))
    }
}

/// Head (40%) + tail (60%) view with a paging hint.
fn view(s: &str, budget: usize, id: Option<u64>, stream: &str) -> String {
    if s.len() <= budget {
        let mut v = s.to_string();
        if !v.ends_with('\n') {
            v.push('\n');
        }
        return v;
    }
    let head_end = floor_boundary(s, budget * 2 / 5);
    let tail_start = ceil_boundary(s, s.len() - budget * 3 / 5);
    format!(
        "{}\n…[{} bytes omitted; read_output id={} stream={} offset={}]…\n{}\n",
        &s[..head_end],
        tail_start - head_end,
        id.unwrap_or(0),
        stream,
        head_end,
        &s[tail_start..]
    )
}

fn shell_quote(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./=:,@%+".contains(&b))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Deserialize)]
pub struct ReadOutputArgs {
    id: u64,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    limit: Option<usize>,
}

pub fn read_output(app: &AppState, a: ReadOutputArgs) -> ToolResult {
    let stderr = matches!(a.stream.as_deref(), Some("stderr"));
    let limit = a
        .limit
        .unwrap_or(app.cfg.limits.max_output_chars - 200)
        .clamp(100, app.cfg.limits.max_output_chars - 200);
    let (chunk, start, total) = app
        .outputs
        .get(a.id, stderr, a.offset, limit)
        .ok_or_else(|| ToolError::msg("unknown output id (only recent outputs are kept)"))?;
    let end = start + chunk.len();
    let mut s = format!("[bytes {start}-{end} of {total}]\n{chunk}");
    if end < total {
        let _ = writeln!(s, "\n[more: offset={end}]");
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_truncates() {
        let s = "x".repeat(10_000);
        let v = view(&s, 1000, Some(7), "stdout");
        assert!(v.len() < 1200);
        assert!(v.contains("read_output id=7"));
    }

    #[test]
    fn quoting() {
        assert_eq!(shell_quote(&["a b".into(), "c".into()]), "'a b' c");
    }
}
