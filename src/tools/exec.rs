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

/// How long a command waits for a free slot before it is refused.
const COMMAND_QUEUE_WAIT: Duration = Duration::from_secs(60);

pub struct Captured {
    pub id: u64,
    pub stdout: String,
    pub stderr: String,
}

impl Captured {
    fn bytes(&self) -> usize {
        self.stdout.len() + self.stderr.len()
    }
}

/// Recent full command outputs for `read_output`, bounded by count and by
/// total bytes (oldest dropped first).
pub struct OutputStore {
    inner: Mutex<(u64, VecDeque<Captured>)>,
    cap: usize,
    max_bytes: usize,
}

impl OutputStore {
    pub fn new(cap: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new((0, VecDeque::new())),
            cap: cap.max(1),
            max_bytes,
        }
    }

    fn reserve(&self) -> u64 {
        let mut g = crate::util::lock(&self.inner);
        g.0 += 1;
        g.0
    }

    fn put(&self, id: u64, stdout: String, stderr: String) {
        let mut g = crate::util::lock(&self.inner);
        g.1.push_back(Captured { id, stdout, stderr });
        let mut total: usize = g.1.iter().map(Captured::bytes).sum();
        while g.1.len() > self.cap || (total > self.max_bytes && g.1.len() > 1) {
            if let Some(old) = g.1.pop_front() {
                total -= old.bytes();
            }
        }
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

/// Process groups of commands that are still running.
#[derive(Default)]
pub struct ProcRegistry(Mutex<std::collections::HashSet<i32>>);

impl ProcRegistry {
    /// SIGKILL every running command's process group. Returns how many.
    pub fn kill_all(&self) -> usize {
        let groups: Vec<i32> = crate::util::lock(&self.0).drain().collect();
        for &g in &groups {
            kill_group(g);
        }
        groups.len()
    }
}

fn kill_group(pgid: i32) {
    // SAFETY: plain syscall on a process group this server created.
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }
}

/// Owns a command's process group: killing it (explicitly, or on drop when
/// the request is cancelled or times out at the HTTP layer) ends the child
/// and every grandchild. Declared after the `Child`, so it drops first,
/// while the leader is not yet reaped and the group id cannot be reused.
struct GroupGuard<'a> {
    pgid: Option<i32>,
    reg: &'a ProcRegistry,
}

impl<'a> GroupGuard<'a> {
    fn new(pid: Option<u32>, reg: &'a ProcRegistry) -> Self {
        let pgid = pid.and_then(|p| i32::try_from(p).ok());
        if let Some(g) = pgid {
            crate::util::lock(&reg.0).insert(g);
        }
        Self { pgid, reg }
    }

    fn kill(&mut self) {
        if let Some(g) = self.pgid.take() {
            if crate::util::lock(&self.reg.0).remove(&g) {
                kill_group(g);
            }
        }
    }
}

impl Drop for GroupGuard<'_> {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Resource limits applied in the child before `exec`.
fn child_limits(lim: &crate::config::Limits) -> impl FnMut() -> std::io::Result<()> {
    let nice = lim.command_nice;
    let mem = lim.command_max_memory_mb.saturating_mul(1024 * 1024);
    let fsize = lim.command_max_file_mb.saturating_mul(1024 * 1024);
    move || {
        let set = |res, v: u64| {
            let r = libc::rlimit {
                rlim_cur: v,
                rlim_max: v,
            };
            // SAFETY: setrlimit is async-signal-safe; fine between fork and exec.
            unsafe { libc::setrlimit(res, &r) };
        };
        set(libc::RLIMIT_CORE, 0); // no core dumps of build memory
        if mem > 0 {
            set(libc::RLIMIT_AS, mem);
        }
        if fsize > 0 {
            set(libc::RLIMIT_FSIZE, fsize);
        }
        // SAFETY: as above.
        unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) };
        Ok(())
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

    // Wait for a slot rather than fail: a refusal costs the agent a retry.
    let Ok(Ok(_permit)) = tokio::time::timeout(COMMAND_QUEUE_WAIT, app.cmd_sem.acquire()).await
    else {
        return Err(ToolError::msg(format!(
            "all {} command slots stayed busy for {}s; retry later",
            lim.max_concurrent_commands,
            COMMAND_QUEUE_WAIT.as_secs()
        )));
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
    // SAFETY: the closure only makes async-signal-safe syscalls.
    unsafe {
        cmd.pre_exec(child_limits(lim));
    }

    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| ToolError::msg(format!("spawn failed: {e}")))?;
    let mut group = GroupGuard::new(child.id(), &app.procs);
    let cap = lim.capture_bytes;
    let out_task = tokio::spawn(read_capped(child.stdout.take().unwrap(), cap));
    let err_task = tokio::spawn(read_capped(child.stderr.take().unwrap(), cap));

    // The child leads its own process group: killing the group also ends
    // grandchildren (a forked server, a stray watcher), on timeout and after a
    // normal exit alike, so nothing the agent started outlives its command.
    let status =
        if let Ok(s) = tokio::time::timeout(Duration::from_secs(timeout), child.wait()).await {
            group.kill();
            Some(s.map_err(ToolError::io)?)
        } else {
            group.kill();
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

    // Valid UTF-8 (the usual case) is reused as is, without a second copy.
    let text = |b: Vec<u8>| {
        String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    };
    let capped = out_total > out.len() || err_total > err.len();
    let stdout = text(out);
    let stderr = text(err);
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
    if capped {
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
    // Reserve an id now; the full text is moved into the store once the
    // views are built, instead of being copied.
    let id = need_store.then(|| app.outputs.reserve());
    let (out_budget, err_budget) = split_budget(budget, stdout.len(), stderr.len());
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
    if let Some(id) = id {
        app.outputs.put(id, stdout, stderr);
    }
    let ok = status.is_some_and(|s| s.success());
    if ok {
        Ok(text)
    } else {
        Err(ToolError::Output(text))
    }
}

/// Output budget for (stdout, stderr). When both fit, nothing is cut (a cut
/// view would point at an output that was never stored); otherwise stderr
/// keeps at least a third, more if stdout does not need its share.
fn split_budget(budget: usize, out: usize, err: usize) -> (usize, usize) {
    if out + err <= budget {
        return (out, err);
    }
    if err == 0 {
        return (budget, 0);
    }
    if out == 0 {
        return (0, budget);
    }
    let e = (budget / 3).max(budget.saturating_sub(out)).min(budget);
    (budget - e, e)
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
    fn output_store_is_bounded_by_bytes() {
        let st = OutputStore::new(10, 1000);
        let a = st.reserve();
        st.put(a, "x".repeat(600), String::new());
        let b = st.reserve();
        st.put(b, "y".repeat(600), String::new());
        assert!(st.get(a, false, 0, 10).is_none(), "oldest dropped");
        assert!(st.get(b, false, 0, 10).is_some());
        // A single entry above the cap is still kept, alone.
        let c = st.reserve();
        st.put(c, "z".repeat(5000), String::new());
        assert!(st.get(b, false, 0, 10).is_none());
        assert_eq!(st.get(c, false, 0, 10).unwrap().2, 5000);
    }

    #[test]
    fn view_truncates() {
        let s = "x".repeat(10_000);
        let v = view(&s, 1000, Some(7), "stdout");
        assert!(v.len() < 1200);
        assert!(v.contains("read_output id=7"));
    }

    #[test]
    fn budget_split_never_cuts_output_that_fits() {
        // Fits overall: shown whole, even though stdout is over 2/3.
        assert_eq!(split_budget(100, 80, 10), (80, 10));
        assert_eq!(split_budget(100, 0, 200), (0, 100));
        assert_eq!(split_budget(100, 200, 0), (100, 0));
        // Both large: stderr keeps a third.
        assert_eq!(split_budget(99, 500, 500), (66, 33));
        // Small stdout leaves the rest to stderr.
        assert_eq!(split_budget(100, 10, 500), (10, 90));
    }

    #[test]
    fn quoting() {
        assert_eq!(shell_quote(&["a b".into(), "c".into()]), "'a b' c");
    }
}
