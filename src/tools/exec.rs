//! `run_command` and `read_output`.
//!
//! Commands run without a shell, from an allowlist, with a clean environment,
//! stdin closed, in their own process group (killed as a group when they end,
//! time out or are stopped), with captured output capped in memory.
//!
//! Each command is a job that runs on its own task: the call waits for it up
//! to `limits.command_wait_secs` (under the ~100 s a proxy such as Cloudflare
//! allows a response), then returns what it has. A longer command keeps
//! running, even if the connection drops, and `read_output` waits for it,
//! pages its output or stops it. Long output is shown as head + tail.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Notify;

use super::{ToolError, ToolResult};
use crate::policy::path::Intent;
use crate::server::App;
use crate::util::{ceil_boundary, floor_boundary, lock};

/// How long a command waits for a free slot before it is refused.
const COMMAND_QUEUE_WAIT: Duration = Duration::from_secs(60);

/// Added to a refusal, so the agent hands the step to the owner instead of
/// trying variants (each costs tokens) or a long list they must debug.
const ASK_OWNER: &str = "Do not work around it. If it must run, ask the owner \
                         to run it: one command and one line on why.";

#[derive(Default)]
struct Stream {
    buf: Vec<u8>,
    /// Bytes produced, including those past the capture cap.
    total: usize,
}

struct End {
    status: String,
    ok: bool,
    secs: f64,
}

/// One command. Its output is captured live while it runs and kept
/// afterwards for `read_output`.
pub struct Job {
    id: u64,
    title: String,
    started: Instant,
    cap: usize,
    out: Mutex<Stream>,
    err: Mutex<Stream>,
    end: OnceLock<End>,
    ended: Notify,
    stop: Notify,
}

impl Job {
    fn running(&self) -> bool {
        self.end.get().is_none()
    }

    fn bytes(&self) -> usize {
        lock(&self.out).buf.len() + lock(&self.err).buf.len()
    }

    /// Wait up to `d` for the command to end; true if it has.
    async fn wait(&self, d: Duration) -> bool {
        let ended = self.ended.notified();
        tokio::pin!(ended);
        ended.as_mut().enable();
        if !self.running() {
            return true;
        }
        let _ = tokio::time::timeout(d, ended).await;
        !self.running()
    }

    fn finish(&self, end: End) {
        let _ = self.end.set(end);
        self.ended.notify_waiters();
    }

    fn stream(&self, stderr: bool) -> &Mutex<Stream> {
        if stderr {
            &self.err
        } else {
            &self.out
        }
    }

    /// Captured text of both streams, and whether capture was capped.
    fn texts(&self) -> (String, String, bool) {
        let text = |m: &Mutex<Stream>| {
            let s = lock(m);
            (
                String::from_utf8_lossy(&s.buf).into_owned(),
                s.total > s.buf.len(),
            )
        };
        let ((o, oc), (e, ec)) = (text(&self.out), text(&self.err));
        (o, e, oc || ec)
    }
}

/// Recent commands: every running one, plus finished ones bounded by count
/// and by total bytes (oldest dropped first).
pub struct Jobs {
    inner: Mutex<(u64, VecDeque<Arc<Job>>)>,
    cap: usize,
    max_bytes: usize,
}

impl Jobs {
    pub fn new(cap: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new((0, VecDeque::new())),
            cap: cap.max(1),
            max_bytes,
        }
    }

    fn add(&self, title: String, cap: usize) -> Arc<Job> {
        let mut g = lock(&self.inner);
        g.0 += 1;
        let job = Arc::new(Job {
            id: g.0,
            title,
            started: Instant::now(),
            cap,
            out: Mutex::default(),
            err: Mutex::default(),
            end: OnceLock::new(),
            ended: Notify::new(),
            stop: Notify::new(),
        });
        g.1.push_back(Arc::clone(&job));
        job
    }

    fn get(&self, id: u64) -> Option<Arc<Job>> {
        lock(&self.inner).1.iter().find(|j| j.id == id).cloned()
    }

    /// Drop the oldest finished jobs while over the count or byte cap (the
    /// newest finished one is always kept).
    fn trim(&self) {
        let mut g = lock(&self.inner);
        let mut total: usize = g.1.iter().map(|j| j.bytes()).sum();
        while g.1.len() > self.cap || total > self.max_bytes {
            let done = g.1.iter().filter(|j| !j.running()).count();
            let Some(i) = g.1.iter().position(|j| !j.running()).filter(|_| done > 1) else {
                break;
            };
            if let Some(old) = g.1.remove(i) {
                total -= old.bytes();
            }
        }
    }
}

/// Process groups of commands that are still running.
#[derive(Default)]
pub struct ProcRegistry(Mutex<std::collections::HashSet<i32>>);

impl ProcRegistry {
    /// SIGKILL every running command's process group. Returns how many.
    pub fn kill_all(&self) -> usize {
        let groups: Vec<i32> = lock(&self.0).drain().collect();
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

/// Owns a command's process group: killing it (explicitly, or on drop) ends
/// the child and every grandchild. Declared after the `Child`, so it drops
/// first, while the leader is not yet reaped and the group id cannot be reused.
struct GroupGuard {
    pgid: Option<i32>,
    app: App,
}

impl GroupGuard {
    fn new(pid: Option<u32>, app: App) -> Self {
        let pgid = pid.and_then(|p| i32::try_from(p).ok());
        if let Some(g) = pgid {
            lock(&app.procs.0).insert(g);
        }
        Self { pgid, app }
    }

    fn kill(&mut self) {
        if let Some(g) = self.pgid.take() {
            if lock(&self.app.procs.0).remove(&g) {
                kill_group(g);
            }
        }
    }
}

impl Drop for GroupGuard {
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
    #[serde(default)]
    wait_secs: Option<u64>,
}

/// Copy a pipe into a job stream, keeping the first `cap` bytes.
async fn pump<R: AsyncRead + Unpin>(mut r: R, job: Arc<Job>, stderr: bool) {
    let mut chunk = [0u8; 16384];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut s = lock(job.stream(stderr));
                s.total += n;
                let take = n.min(job.cap.saturating_sub(s.buf.len()));
                s.buf.extend_from_slice(&chunk[..take]);
            }
        }
    }
}

/// How long one call may wait for a command, as asked, within the limit.
fn wait_for(app: &App, asked: Option<u64>) -> Duration {
    let max = app.cfg.limits.command_wait_secs;
    Duration::from_secs(asked.unwrap_or(max).min(max))
}

pub async fn run_command(app: &App, a: RunArgs) -> ToolResult {
    let refuse = |e: String| ToolError::msg(format!("{e}. {ASK_OWNER}"));
    let mode = app.cfg.server.mode;
    let rule = app
        .policy
        .check(mode, &a.program, &a.args)
        .map_err(refuse)?
        .clone();
    let cwd = app
        .guard
        .resolve(a.cwd.as_deref().unwrap_or("."), Intent::Existing)?;
    if !cwd.abs.is_dir() {
        return Err(ToolError::msg("cwd is not a directory"));
    }
    for arg in &a.args {
        if let Err(e) = app.guard.check_arg_path(&cwd.abs, arg) {
            return Err(refuse(format!("argument '{arg}': {e}")));
        }
    }
    let lim = &app.cfg.limits;
    let timeout = a
        .timeout_secs
        .or(rule.rule.timeout_secs)
        .unwrap_or(lim.command_timeout_secs)
        .clamp(1, lim.max_command_timeout_secs);
    let called = Instant::now();
    let wait = wait_for(app, a.wait_secs);

    // Wait for a slot rather than fail: a refusal costs the agent a retry.
    // The slot is held by the job until the command ends.
    let Ok(Ok(permit)) =
        tokio::time::timeout(COMMAND_QUEUE_WAIT, Arc::clone(&app.cmd_sem).acquire_owned()).await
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

    let mut child = cmd
        .spawn()
        .map_err(|e| ToolError::msg(format!("spawn failed: {e}")))?;
    let group = GroupGuard::new(child.id(), Arc::clone(app));
    let title = format!("$ {} {}", a.program, shell_quote(&a.args));
    let job = app.jobs.add(title, lim.capture_bytes);
    let out = tokio::spawn(pump(child.stdout.take().unwrap(), Arc::clone(&job), false));
    let err = tokio::spawn(pump(child.stderr.take().unwrap(), Arc::clone(&job), true));
    tokio::spawn(drive(
        Arc::clone(app),
        child,
        group,
        permit,
        Arc::clone(&job),
        (out, err),
        timeout,
    ));
    job.wait(wait.saturating_sub(called.elapsed())).await;
    render(app, &job)
}

/// Run a job to its end: exit, timeout, `stop`, or the owner's kill switch.
/// The child leads its own process group: killing the group also ends
/// grandchildren (a forked server, a stray watcher), after a normal exit too,
/// so nothing the agent started outlives its command.
async fn drive(
    app: App,
    mut child: tokio::process::Child,
    mut group: GroupGuard,
    _slot: tokio::sync::OwnedSemaphorePermit,
    job: Arc<Job>,
    pumps: (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>),
    timeout: u64,
) {
    let deadline = tokio::time::sleep(Duration::from_secs(timeout));
    tokio::pin!(deadline);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let ended = loop {
        tokio::select! {
            s = child.wait() => break s.map_err(|e| format!("wait failed: {e}")),
            () = &mut deadline => break Err(format!("TIMED OUT after {timeout}s, killed")),
            () = job.stop.notified() => break Err("stopped".into()),
            _ = tick.tick() => if app.is_disabled() {
                break Err("stopped: server locked by owner".into());
            },
        }
    };
    group.kill();
    if ended.is_err() {
        let _ = child.kill().await;
    }
    // Grandchildren may keep pipes open; don't wait forever for EOF.
    for p in [pumps.0, pumps.1] {
        let abort = p.abort_handle();
        if tokio::time::timeout(Duration::from_secs(2), p)
            .await
            .is_err()
        {
            abort.abort();
        }
    }
    let (status, ok) = match ended {
        Ok(s) => (
            s.code()
                .map_or_else(|| "killed by signal".into(), |c| format!("exit {c}")),
            s.success(),
        ),
        Err(why) => (why, false),
    };
    job.finish(End {
        status,
        ok,
        secs: job.started.elapsed().as_secs_f64(),
    });
    app.jobs.trim();
}

/// A job as the agent sees it: the result once it ended (an error result if
/// it failed), else what it printed so far and how to follow up.
fn render(app: &App, job: &Job) -> ToolResult {
    let lim = &app.cfg.limits;
    let (stdout, stderr, capped) = job.texts();
    let end = job.end.get();
    let mut text = match end {
        Some(e) => format!("{} ({}, {:.2}s)\n", job.title, e.status, e.secs),
        None => format!(
            "{} (running {}s, id={})\n",
            job.title,
            job.started.elapsed().as_secs(),
            job.id
        ),
    };
    if capped {
        let _ = writeln!(
            text,
            "[capture capped at {} per stream; {} stdout / {} stderr bytes produced]",
            crate::util::human_size(job.cap as u64),
            lock(&job.out).total,
            lock(&job.err).total
        );
    }
    // While it runs, a short view is enough: the full text comes at the end.
    let room = if end.is_some() {
        lim.max_output_chars
    } else {
        lim.max_output_chars.min(4_000)
    };
    let budget = room.saturating_sub(text.len() + 200);
    let (ob, eb) = split_budget(budget, stdout.len(), stderr.len());
    if !stdout.is_empty() {
        text.push_str(&view(&stdout, ob, job.id, "stdout"));
    }
    if !stderr.is_empty() {
        if !stdout.is_empty() {
            text.push_str("\n--- stderr ---\n");
        }
        text.push_str(&view(&stderr, eb, job.id, "stderr"));
    }
    match end {
        None => {
            let _ = writeln!(
                text,
                "[still running; read_output id={} waits up to {}s more, stop=true ends it]",
                job.id, lim.command_wait_secs
            );
            Ok(text)
        }
        Some(e) => {
            if stdout.is_empty() && stderr.is_empty() {
                text.push_str("(no output)\n");
            }
            if e.ok {
                Ok(text)
            } else {
                Err(ToolError::Output(text))
            }
        }
    }
}

/// Output budget for (stdout, stderr). When both fit, nothing is cut;
/// otherwise stderr keeps at least a third, more if stdout does not need it.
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
fn view(s: &str, budget: usize, id: u64, stream: &str) -> String {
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
        id,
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
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    wait_secs: Option<u64>,
    #[serde(default)]
    stop: bool,
}

/// Follow up on a command: wait for it (or stop it), then show its result,
/// or with `offset` one page of a stream.
pub async fn read_output(app: &App, a: ReadOutputArgs) -> ToolResult {
    let job = app
        .jobs
        .get(a.id)
        .ok_or_else(|| ToolError::msg("unknown output id (only recent outputs are kept)"))?;
    if a.stop && job.running() {
        job.stop.notify_one();
        job.wait(Duration::from_secs(5)).await;
    } else if a.offset.is_none() {
        job.wait(wait_for(app, a.wait_secs)).await;
    }
    let Some(offset) = a.offset else {
        return render(app, &job);
    };
    let max = app.cfg.limits.max_output_chars - 200;
    let limit = a.limit.unwrap_or(max).clamp(100, max);
    let stderr = matches!(a.stream.as_deref(), Some("stderr"));
    let (chunk, start, total) = {
        let st = lock(job.stream(stderr));
        let s = String::from_utf8_lossy(&st.buf);
        let start = ceil_boundary(&s, offset.min(s.len()));
        let end = floor_boundary(&s, start.saturating_add(limit).min(s.len()));
        (s[start..end].to_string(), start, s.len())
    };
    let end = start + chunk.len();
    let mut s = format!("[bytes {start}-{end} of {total}]\n{chunk}");
    if end < total {
        let _ = writeln!(s, "\n[more: offset={end}]");
    }
    if job.running() {
        s.push_str("[still running]\n");
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(jobs: &Jobs, text: &str) -> u64 {
        let j = jobs.add("t".into(), 1 << 20);
        lock(&j.out).buf.extend_from_slice(text.as_bytes());
        j.finish(End {
            status: "exit 0".into(),
            ok: true,
            secs: 0.0,
        });
        jobs.trim();
        j.id
    }

    #[test]
    fn jobs_are_bounded_by_bytes_but_running_ones_stay() {
        let st = Jobs::new(10, 1000);
        let a = done(&st, &"x".repeat(600));
        let b = done(&st, &"y".repeat(600));
        assert!(st.get(a).is_none(), "oldest dropped");
        assert!(st.get(b).is_some());
        // A running job is never dropped; the newest finished one is kept.
        let r = st.add("run".into(), 1 << 20);
        lock(&r.out).buf.extend_from_slice(&[b'r'; 5000]);
        let c = done(&st, &"z".repeat(5000));
        assert!(st.get(b).is_none());
        assert!(st.get(r.id).is_some() && st.get(c).is_some());
    }

    #[test]
    fn view_truncates() {
        let s = "x".repeat(10_000);
        let v = view(&s, 1000, 7, "stdout");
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
