//! Command allowlist. A command runs only if some rule matches its program,
//! its first argument (subcommand) and contains none of the rule's denied args.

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
        let candidates: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| r.rule.program == program)
            .collect();
        if candidates.is_empty() {
            return Err(format!(
                "program '{program}' is not allowlisted (allowed: {})",
                self.summary_programs(mode)
            ));
        }
        let mut last_err = String::new();
        for c in candidates {
            if mode == Mode::ReadOnly && !c.rule.read_only {
                last_err = "server is in read_only mode".into();
                continue;
            }
            if !c.rule.subcommands.is_empty() {
                match args.first() {
                    Some(sc) if c.rule.subcommands.iter().any(|s| s == sc) => {}
                    _ => {
                        last_err = format!(
                            "first argument must be one of: {}",
                            c.rule.subcommands.join(", ")
                        );
                        continue;
                    }
                }
            }
            if let Some(bad) = args
                .iter()
                .find(|a| denied(&c.rule.deny_args, &c.rule.value_flags, a))
            {
                last_err = format!("argument '{bad}' is not allowed");
                continue;
            }
            return Ok(c);
        }
        Err(last_err)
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

/// Is `arg` one of the denied options, in any spelling the program accepts?
/// Git (like most parse-options programs) takes unambiguous abbreviations of
/// long options (`--no-veri`), `--opt=value`, attached short values (`-cX`)
/// and bundled short flags (`-qan`), so all of those count as a match. A
/// bundle ends at a non-letter or at one of `value_flags` (`-mnew` is
/// `-m new` when `-m` takes a value).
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
        let cfg: crate::config::Config = toml::from_str(&format!(
            "[server]\npublic_url='https://x.example'\ndata_dir='/tmp/x'\n[[workspace]]\nname='w'\npath='/tmp'\n{}",
            crate::config::DEFAULT_COMMANDS_TOML
        ))
        .unwrap();
        CommandPolicy::new(&cfg.commands).unwrap()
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
        assert!(p.check(Mode::ReadWrite, "git", &a(&["push"])).is_err());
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
        assert!(e.contains("not allowlisted"));
        assert!(p.check(Mode::ReadWrite, "git\0", &[]).is_err());
    }
}
