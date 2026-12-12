//! `search`: regex/literal content search, gitignore-aware, grouped output.

use std::fmt::Write as _;

use globset::GlobBuilder;
use ignore::WalkBuilder;
use regex::RegexBuilder;
use serde::Deserialize;

use super::{ToolError, ToolResult};
use crate::policy::path::Intent;
use crate::server::AppState;
use crate::util::clip_line;

fn d_dot() -> String {
    ".".into()
}

#[derive(Deserialize)]
pub struct SearchArgs {
    pattern: String,
    #[serde(default = "d_dot")]
    path: String,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    literal: bool,
    #[serde(default)]
    ignore_case: bool,
    #[serde(default)]
    context: Option<usize>,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    hidden: bool,
    /// Only list matching files (with match counts).
    #[serde(default)]
    files_only: bool,
}

/// Stop a search after reading this much file content.
const MAX_SCAN_BYTES: u64 = 512 * 1024 * 1024;

pub fn search(app: &AppState, a: SearchArgs) -> ToolResult {
    if a.pattern.is_empty() {
        return Err(ToolError::msg("pattern is empty"));
    }
    let r = app.guard.resolve(&a.path, Intent::Existing)?;
    let pat = if a.literal {
        regex::escape(&a.pattern)
    } else {
        a.pattern.clone()
    };
    let re = RegexBuilder::new(&pat)
        .case_insensitive(a.ignore_case)
        .size_limit(10 * 1024 * 1024)
        .build()
        .map_err(|e| ToolError::msg(format!("bad regex: {e}")))?;
    let glob = match &a.glob {
        Some(g) => Some(
            GlobBuilder::new(g)
                .literal_separator(false)
                .build()
                .map_err(|e| ToolError::msg(format!("bad glob: {e}")))?
                .compile_matcher(),
        ),
        None => None,
    };
    let ctx = a.context.unwrap_or(0).min(10);
    let max = a.max_results.unwrap_or(100).clamp(1, 2000);
    let budget = app.cfg.limits.max_output_chars.saturating_sub(300);
    let max_file = app.cfg.limits.max_file_bytes;

    let mut out = String::new();
    let mut matches = 0usize;
    let mut files = 0usize;
    let mut truncated = false;
    // A search never runs unbounded: a time budget and a cap on bytes read.
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(app.cfg.limits.walk_budget_secs);
    let mut scanned: u64 = 0;
    let mut budget_hit = false;

    let walker = WalkBuilder::new(&r.abs)
        .hidden(!a.hidden)
        .follow_links(false)
        .sort_by_file_name(std::cmp::Ord::cmp)
        .build();
    'files: for entry in walker.flatten() {
        if entry.path_is_symlink() || !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let p = entry.path();
        if let Some(g) = &glob {
            let rel = p.strip_prefix(&r.abs).unwrap_or(p);
            let name_match = p.file_name().is_some_and(|n| g.is_match(n));
            if !g.is_match(rel) && !name_match {
                continue;
            }
        }
        if scanned > MAX_SCAN_BYTES || std::time::Instant::now() > deadline {
            budget_hit = true;
            break;
        }
        let Some(text) = super::fs::read_text_for_search(&app.guard, p, max_file) else {
            continue;
        };
        scanned += text.len() as u64;
        if !re.is_match(&text) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        let hits: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| re.is_match(l))
            .map(|(i, _)| i)
            .collect();
        if hits.is_empty() {
            continue; // multi-line match only; skip in line mode
        }
        files += 1;
        let name = app.guard.display_abs(p);
        if a.files_only {
            let _ = writeln!(out, "{name} ({})", hits.len());
            matches += hits.len();
            if matches >= max || out.len() >= budget {
                truncated = true;
                break;
            }
            continue;
        }
        out.push_str(&name);
        out.push('\n');
        let mut last_printed: Option<usize> = None;
        for &h in &hits {
            if matches >= max || out.len() >= budget {
                truncated = true;
                break 'files;
            }
            matches += 1;
            let start = h.saturating_sub(ctx);
            let end = (h + ctx).min(lines.len() - 1);
            if let Some(lp) = last_printed {
                if start > lp + 1 {
                    out.push_str("  --\n");
                }
            }
            let from = last_printed.map_or(start, |lp| (lp + 1).max(start));
            for (i, line) in lines.iter().enumerate().take(end + 1).skip(from) {
                let sep = if i == h || re.is_match(line) && hits.binary_search(&i).is_ok() {
                    ':'
                } else {
                    '-'
                };
                let _ = writeln!(
                    out,
                    "  {}{} {}",
                    i + 1,
                    sep,
                    clip_line(line.trim_end(), 400)
                );
            }
            last_printed = Some(end.max(last_printed.unwrap_or(0)));
        }
    }
    let budget_note = "search budget reached (time or bytes read); narrow path/glob";
    if matches == 0 {
        return Ok(if budget_hit {
            format!("no matches so far; {budget_note}")
        } else {
            "no matches".into()
        });
    }
    let mut footer = format!("[{matches} match(es) in {files} file(s)");
    if truncated {
        footer.push_str("; stopped early, narrow path/glob or raise max_results");
    } else if budget_hit {
        let _ = write!(footer, "; {budget_note}");
    }
    footer.push_str("]\n");
    out.push_str(&footer);
    Ok(out)
}
