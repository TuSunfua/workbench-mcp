//! Terminal output: bold and dim only, on a terminal without NO_COLOR, and the log format.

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
/// A finished action, as a plain line on stdout.
pub fn ok(msg: &str) {
    println!("{msg}");
}

/// Something worth a look, marked "note:".
pub fn note(msg: &str) {
    println!("{} {msg}", bold("note:"));
}

/// A QR code for the terminal, two modules per character cell, each line
/// indented, with a one-module light border on all four sides. On a
/// terminal it is drawn black on white whatever the theme; piped, light
/// modules are blocks, which scans on a dark background.
pub fn qr(data: &str, indent: &str) -> Option<String> {
    render_qr(data, indent, color())
}

fn render_qr(data: &str, indent: &str, color: bool) -> Option<String> {
    const QUIET: usize = 1;
    let code = qrcode::QrCode::with_error_correction_level(data, qrcode::EcLevel::L).ok()?;
    let w = code.width();
    let colors = code.to_colors();
    let size = w + 2 * QUIET;
    let light = |x: usize, y: usize| {
        !((QUIET..QUIET + w).contains(&x)
            && (QUIET..QUIET + w).contains(&y)
            && colors[(y - QUIET) * w + (x - QUIET)] == qrcode::Color::Dark)
    };
    let mut out = String::new();
    for y in (0..size).step_by(2) {
        out.push_str(indent);
        // The size is odd, so the last row has no lower half: it is left
        // in the terminal's own background, keeping the border even.
        let lower = |x| (y + 1 < size).then(|| light(x, y + 1));
        if color {
            let mut last = None;
            for x in 0..size {
                let cell = (light(x, y), lower(x));
                if last != Some(cell) {
                    let fg = if cell.0 { 231 } else { 16 };
                    match cell.1 {
                        Some(l) => {
                            let bg = if l { 231 } else { 16 };
                            out.push_str(&format!("\x1b[38;5;{fg};48;5;{bg}m"));
                        }
                        None => out.push_str(&format!("\x1b[38;5;{fg};49m")),
                    }
                    last = Some(cell);
                }
                out.push('\u{2580}');
            }
            out.push_str("\x1b[0m");
        } else {
            for x in 0..size {
                out.push(match (light(x, y), lower(x).unwrap_or(false)) {
                    (true, true) => '\u{2588}',
                    (true, false) => '\u{2580}',
                    (false, true) => '\u{2584}',
                    (false, false) => ' ',
                });
            }
        }
        out.push('\n');
    }
    Some(out)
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

#[cfg(test)]
mod tests {
    #[test]
    fn qr_cells_match_the_modules() {
        let data =
            "otpauth://totp/workbench-mcp:owner?secret=JBSWY3DPEHPK3PXP&issuer=workbench-mcp";
        let code = qrcode::QrCode::with_error_correction_level(data, qrcode::EcLevel::L).unwrap();
        let (w, colors) = (code.width(), code.to_colors());
        let out = super::qr(data, "  ").unwrap();
        let rows: Vec<Vec<char>> = out
            .lines()
            .map(|l| l.strip_prefix("  ").unwrap().chars().collect())
            .collect();
        let size = w + 2;
        assert_eq!(rows.len(), size.div_ceil(2));
        for y in 0..size {
            for x in 0..size {
                let c = rows[y / 2][x];
                let light = if y % 2 == 0 {
                    matches!(c, '\u{2588}' | '\u{2580}')
                } else {
                    matches!(c, '\u{2588}' | '\u{2584}')
                };
                let inside = (1..w + 1).contains(&x) && (1..w + 1).contains(&y);
                let dark = inside && colors[(y - 1) * w + (x - 1)] == qrcode::Color::Dark;
                assert_eq!(light, !dark, "({x},{y})");
            }
        }
    }

    #[test]
    fn colored_qr_border_is_even() {
        let data = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        let w = qrcode::QrCode::with_error_correction_level(data, qrcode::EcLevel::L)
            .unwrap()
            .width();
        let out = super::render_qr(data, "", true).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), (w + 2).div_ceil(2));
        let white_top = "\x1b[38;5;231;48;5;";
        assert!(lines[0].starts_with(white_top), "top row is border");
        let last = lines.last().unwrap();
        assert!(
            last.starts_with("\x1b[38;5;231;49m"),
            "lower half left to the terminal"
        );
        assert!(
            !last.contains("48;5;231"),
            "no extra light band at the bottom"
        );
        for l in &lines {
            assert_eq!(l.matches('\u{2580}').count(), w + 2);
        }
    }
}
