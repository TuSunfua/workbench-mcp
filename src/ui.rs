//! Terminal output: colors only on a terminal without NO_COLOR, and the log format.

use std::io::IsTerminal;
use std::sync::OnceLock;

fn color() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none())
}

fn paint(code: &str, s: &str) -> String {
    if color() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}

/// "✓ msg" on stdout.
pub fn ok(msg: &str) {
    println!("{} {msg}", green("✓"));
}

/// "! msg" on stdout, for things worth a look.
pub fn note(msg: &str) {
    println!("{} {msg}", yellow("!"));
}

/// Log lines: local time on a terminal, none under systemd (journald stamps
/// them), level, message.
pub fn init_logging() {
    let tty = std::io::stderr().is_terminal();
    let b = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "workbench_mcp=info".into()),
        )
        .with_target(false)
        .with_ansi(tty && std::env::var_os("NO_COLOR").is_none())
        .with_writer(std::io::stderr);
    if tty {
        b.with_timer(LocalTime).init();
    } else {
        b.without_time().init();
    }
}

struct LocalTime;

impl tracing_subscriber::fmt::time::FormatTime for LocalTime {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        let now = crate::util::now_secs() as libc::time_t;
        // SAFETY: localtime_r writes only into `tm`.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&now, &mut tm) };
        write!(w, "{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}
