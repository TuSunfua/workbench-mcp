//! Command allowlist: program, subcommand and denied arguments.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::config::{CommandRule, Mode};

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule: CommandRule,
    pub exe: PathBuf,
}

#[derive(Debug)]
pub struct CommandPolicy {
    rules: Vec<CompiledRule>,
}

impl CommandPolicy {
    pub fn new(rules: &[CommandRule]) -> anyhow::Result<Self> {
        let mut out = Vec::new();
        for r in rules {
            let exe = match &r.path {
                Some(p) => {
                    if !p.is_absolute() {
                        anyhow::bail!("command '{}': path must be absolute", r.program);
                    }
                    p.clone()
                }
                None => {
                    if let Some(p) = which(&r.program) {
                        p
                    } else {
                        tracing::warn!(program = %r.program, "not found on PATH; rule disabled");
                        continue;
                    }
                }
            };
            out.push(CompiledRule {
                rule: r.clone(),
                exe,
            });
        }
        Ok(Self { rules: out })
    }

    pub fn check(
        &self,
        mode: Mode,
        program: &str,
        args: &[String],
    ) -> Result<&CompiledRule, String> {
        if args.iter().any(|a| a.contains('\0')) || program.contains('\0') {
            return Err("arguments may not contain NUL".into());
        }
        let rules: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| r.rule.program == program)
            .collect();
        if rules.is_empty() {
            return Err(format!(
                "'{program}' is not allowed in this workspace (allowed: {})",
                self.summary_programs(mode)
            ));
        }
        let runnable: Vec<&CompiledRule> = rules
            .iter()
            .copied()
            .filter(|r| mode == Mode::ReadWrite || r.rule.read_only)
            .collect();
        if runnable.is_empty() {
            return Err(format!(
                "'{program}' only runs in read_write workspaces; this one is read_only"
            ));
        }
        let first = args.first().map(String::as_str);
        let fits = |r: &&CompiledRule| {
            r.rule.subcommands.is_empty()
                || first.is_some_and(|a| r.rule.subcommands.iter().any(|s| s == a))
        };
        let matching: Vec<&CompiledRule> = runnable.iter().copied().filter(fits).collect();
        if matching.is_empty() {
            let mut subs: Vec<&str> = runnable
                .iter()
                .flat_map(|r| r.rule.subcommands.iter().map(String::as_str))
                .collect();
            subs.dedup();
            let mut e = format!(
                "'{program} {}' is not allowed; first argument one of: {}",
                first.unwrap_or(""),
                subs.join(", ")
            );
            if rules.iter().any(fits) {
                e.push_str(&format!(
                    " ('{}' needs a read_write workspace)",
                    first.unwrap_or("")
                ));
            }
            return Err(e);
        }
        let mut bad = None;
        for r in matching {
            match args
                .iter()
                .find(|a| denied(&r.rule.deny_args, &r.rule.value_flags, a))
            {
                None => return Ok(r),
                Some(a) => bad = bad.or(Some(a)),
            }
        }
        Err(format!(
            "argument '{}' is not allowed for {program}",
            bad.map_or("", String::as_str)
        ))
    }

    pub fn summary_programs(&self, mode: Mode) -> String {
        let mut v: Vec<&str> = self
            .rules
            .iter()
            .filter(|r| mode == Mode::ReadWrite || r.rule.read_only)
            .map(|r| r.rule.program.as_str())
            .collect();
        v.dedup();
        if v.is_empty() {
            "none".into()
        } else {
            v.join(", ")
        }
    }

    /// One line per allowed program with its subcommands, for `server_info`.
    pub fn describe(&self, mode: Mode) -> String {
        // (program, subcommands, any first argument allowed)
        let mut groups: Vec<(&str, Vec<&str>, bool)> = Vec::new();
        for r in &self.rules {
            if mode == Mode::ReadOnly && !r.rule.read_only {
                continue;
            }
            let i = groups
                .iter()
                .position(|g| g.0 == r.rule.program)
                .unwrap_or_else(|| {
                    groups.push((&r.rule.program, Vec::new(), false));
                    groups.len() - 1
                });
            let g = &mut groups[i];
            g.2 |= r.rule.subcommands.is_empty();
            for sc in &r.rule.subcommands {
                if !g.1.contains(&sc.as_str()) {
                    g.1.push(sc);
                }
            }
        }
        let mut s = String::new();
        for (program, subs, any) in groups {
            if any || subs.is_empty() {
                let _ = writeln!(s, "  {program}");
            } else {
                let _ = writeln!(s, "  {program} [{}]", subs.join("|"));
            }
        }
        if s.is_empty() {
            s.push_str("  (none)\n");
        }
        s
    }
}

/// Is `arg` a denied option in any spelling git accepts (abbreviated, `=value`, bundled)?
fn denied(deny: &[String], value_flags: &[String], arg: &str) -> bool {
    deny.iter().any(|d| {
        if let Some(name) = d.strip_prefix("--") {
            let Some(given) = arg.strip_prefix("--") else {
                return false;
            };
            let given = given.split_once('=').map_or(given, |(n, _)| n);
            given == name || (given.len() >= 2 && name.starts_with(given))
        } else if let Some(&[flag]) = d.strip_prefix('-').map(str::as_bytes) {
            let Some(group) = arg.strip_prefix('-').filter(|g| !g.starts_with('-')) else {
                return false;
            };
            for b in group.bytes() {
                if b == flag {
                    return true;
                }
                let takes_value = value_flags.iter().any(|v| v.as_bytes() == [b'-', b]);
                if !b.is_ascii_alphabetic() || takes_value {
                    return false;
                }
            }
            false
        } else {
            arg == d
        }
    })
}

pub fn which(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(program);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> CommandPolicy {
        CommandPolicy::new(&crate::config::standard_commands()).unwrap()
    }

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn git_read_only() {
        let p = policy();
        if which("git").is_none() {
            return;
        }
        assert!(p
            .check(Mode::ReadOnly, "git", &a(&["status", "--short"]))
            .is_ok());
        assert!(p
            .check(Mode::ReadOnly, "git", &a(&["commit", "-m", "x"]))
            .is_err());
        assert!(p
            .check(Mode::ReadWrite, "git", &a(&["commit", "-m", "x"]))
            .is_ok());
        let e = p.check(Mode::ReadWrite, "git", &a(&["push"])).unwrap_err();
        assert!(e.contains("status") && e.contains("commit"), "{e}");
        let e = p
            .check(Mode::ReadOnly, "git", &a(&["add", "x"]))
            .unwrap_err();
        assert!(e.contains("needs a read_write workspace"), "{e}");
        assert!(p
            .check(Mode::ReadOnly, "git", &a(&["-c", "core.pager=sh", "log"]))
            .is_err());
        assert!(p
            .check(Mode::ReadOnly, "git", &a(&["diff", "--output=/tmp/x"]))
            .is_err());
        assert!(p
            .check(
                Mode::ReadOnly,
                "git",
                &a(&["diff", "--no-index", "/etc/passwd", "x"])
            )
            .is_err());
        assert!(p
            .check(
                Mode::ReadWrite,
                "git",
                &a(&["commit", "--no-verify", "-m", "x"])
            )
            .is_err());
        // Global options can only come before the subcommand, which must be
        // first, so -c/-C/-n keep their per-command meanings.
        for ok in [
            &["log", "-c"][..],
            &["diff", "-C"],
            &["switch", "-c", "feat"],
            &["add", "-n", "x"],
            &["commit", "-mnew"],
            &["commit", "-C", "HEAD"],
        ] {
            assert!(p.check(Mode::ReadWrite, "git", &a(ok)).is_ok(), "{ok:?}");
        }
        for bad in [
            &["commit", "-n", "-m", "x"][..],
            &["commit", "-qn"],
            &["merge", "--no-verify", "x"],
            &["grep", "-Ocat", "x"],
        ] {
            assert!(p.check(Mode::ReadWrite, "git", &a(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn deny_catches_abbreviations_and_bundles() {
        let d = a(&["--no-verify", "--output", "-n", "-c"]);
        for arg in [
            "--no-verify",
            "--no-veri",
            "--no-v",
            "--output=/tmp/x",
            "--outp=/tmp/x",
            "-n",
            "-qan",
            "-qanm",
            "-cfoo",
            "-pc",
        ] {
            assert!(denied(&d, &[], arg), "{arg} should be denied");
        }
        for arg in ["--name-only", "-m", "-q", "-mx", "--stat", "x-n", "---n"] {
            assert!(!denied(&d, &[], arg), "{arg} should pass");
        }
        // With -m taking a value, the rest of the bundle is its value.
        let v = a(&["-m"]);
        assert!(!denied(&d, &v, "-mnew"));
        assert!(!denied(&d, &v, "-qmnew"));
        assert!(denied(&d, &v, "-qnm"));
        assert!(denied(&d, &[], "-mnew"));
    }

    #[test]
    fn unknown_program() {
        let p = policy();
        let e = p
            .check(Mode::ReadWrite, "bash", &a(&["-c", "id"]))
            .unwrap_err();
        assert!(e.contains("not allowed in this workspace"), "{e}");
        assert!(p.check(Mode::ReadWrite, "git\0", &[]).is_err());
    }
}
