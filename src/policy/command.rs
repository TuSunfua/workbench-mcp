//! Command allowlist. A command runs only if some rule matches its program,
//! its first argument (subcommand) and contains none of the rule's denied args.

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
                None => match which(&r.program) {
                    Some(p) => p,
                    None => {
                        tracing::warn!(program = %r.program, "not found on PATH; rule disabled");
                        continue;
                    }
                },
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
            if let Some(bad) = args.iter().find(|a| denied(&c.rule.deny_args, a)) {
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

    /// One line per allowed rule, for `server_info`.
    pub fn describe(&self, mode: Mode) -> String {
        let mut s = String::new();
        for r in &self.rules {
            if mode == Mode::ReadOnly && !r.rule.read_only {
                continue;
            }
            s.push_str("  ");
            s.push_str(&r.rule.program);
            if !r.rule.subcommands.is_empty() {
                s.push_str(" [");
                s.push_str(&r.rule.subcommands.join("|"));
                s.push(']');
            }
            s.push('\n');
        }
        if s.is_empty() {
            s.push_str("  (none)\n");
        }
        s
    }
}

fn denied(deny: &[String], arg: &str) -> bool {
    deny.iter().any(|d| {
        arg == d
            || (d.starts_with("--") && arg.starts_with(d.as_str()) && arg[d.len()..].starts_with('='))
            // short option with attached value, e.g. -cfoo for -c
            || (d.len() == 2 && d.starts_with('-') && !d.starts_with("--")
                && arg.starts_with(d.as_str()) && !arg.starts_with("--"))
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
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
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
        v.iter().map(|s| s.to_string()).collect()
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
        assert!(p
            .check(Mode::ReadWrite, "git", &a(&["log", "-ccore.x=y"]))
            .is_err());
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
