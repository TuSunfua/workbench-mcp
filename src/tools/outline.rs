//! `outline`: line-based symbol listing with line numbers.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use super::ToolCtx;
use super::{ToolError, ToolResult};
use crate::util::clip_line;

/// Longest signature shown per symbol.
const MAX_SIG: usize = 120;

struct Lang {
    exts: &'static [&'static str],
    /// Alternatives, each matched against one whole line.
    pattern: &'static str,
    /// Code languages skip control-flow lines that look like calls.
    code: bool,
}

static LANGS: LazyLock<Vec<(&'static [&'static str], Regex, bool)>> = LazyLock::new(|| {
    let langs = [
        Lang {
            exts: &["rs"],
            pattern: r#"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe|default|extern\s+"[^"]*")\s+)*(?:fn|struct|enum|trait|impl|mod|type|union|macro_rules!)[\s<!]"#,
            code: true,
        },
        Lang {
            exts: &["py", "pyi"],
            pattern: r"^\s*(?:async\s+)?(?:def|class)\s+\w",
            code: true,
        },
        Lang {
            exts: &["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"],
            pattern: concat!(
                r"^\s*(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:async\s+)?(?:function\*?|class|abstract\s+class|interface|enum|type|namespace|module)\s+[\w$]",
                r"|^\s*(?:export\s+)?(?:const|let|var)\s+[\w$]+\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function|\([^)]*\)\s*(?::[^=]+)?=>|[\w$]+\s*=>)",
                r"|^\s+(?:(?:public|private|protected|static|readonly|async|get|set|override)\s+)*[\w$]+\s*(?:<[^>]*>)?\([^)]*\)\s*(?::\s*[^={]+)?\{\s*$"
            ),
            code: true,
        },
        Lang {
            exts: &["go"],
            pattern: r"^func\s|^type\s+\w+",
            code: true,
        },
        Lang {
            exts: &["java", "kt", "kts", "cs", "scala", "groovy", "dart"],
            pattern: concat!(
                r"^\s*(?:@\w+\s+)*",
                r"(?:(?:public|private|protected|internal|static|final|abstract|sealed|open|override|virtual|async|synchronized|readonly|partial|data|inline|suspend|enum|annotation|case)\s+)*",
                r"(?:class|interface|enum|record|struct|object|trait|fun|def|namespace)\s+\w",
                r"|^\s*(?:(?:public|private|protected|internal|static|final|abstract|override|virtual|async|synchronized)\s+)+(?:[\w<>\[\],.?\s]+\s+)?\w+\s*\([^;]*$"
            ),
            code: true,
        },
        Lang {
            exts: &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx", "m", "mm"],
            pattern: concat!(
                r"^(?:typedef\s+)?(?:struct|class|enum|union|namespace)\s+\w+[^;]*$",
                r"|^(?:template\s*<[^>]*>\s*)?[A-Za-z_][\w\s\*&:<>,]*[\s\*&]\**~?[\w:]+\s*\([^;]*$"
            ),
            code: true,
        },
        Lang {
            exts: &["swift"],
            pattern: r"^\s*(?:@\w+\s+)*(?:(?:public|private|internal|fileprivate|open|final|static|override|mutating)\s+)*(?:func|class|struct|enum|protocol|extension|actor)\s+\w",
            code: true,
        },
        Lang {
            exts: &["rb"],
            pattern: r"^\s*(?:def|class|module)\s+\S",
            code: true,
        },
        Lang {
            exts: &["php"],
            pattern: r"^\s*(?:(?:abstract|final|public|private|protected|static)\s+)*(?:class|interface|trait|enum|function)\s+\w",
            code: true,
        },
        Lang {
            exts: &["sh", "bash", "zsh"],
            pattern: r"^\s*(?:function\s+[\w:-]+|[\w:-]+\s*\(\)\s*\{)",
            code: true,
        },
        Lang {
            exts: &["lua"],
            pattern: r"^\s*(?:local\s+)?function\s+[\w.:]+",
            code: true,
        },
        Lang {
            exts: &["sql"],
            pattern: r"(?i)^\s*create\s+(?:or\s+replace\s+)?(?:temp\w*\s+)?(?:table|view|function|procedure|index|unique\s+index|trigger|type|schema)\s",
            code: false,
        },
        Lang {
            exts: &["md", "markdown", "mdx"],
            pattern: r"^#{1,6}\s+\S",
            code: false,
        },
        Lang {
            exts: &["toml", "ini", "cfg"],
            pattern: r"^\s*\[\[?[^\]]+\]\]?\s*$",
            code: false,
        },
        Lang {
            exts: &["yml", "yaml"],
            pattern: r"^[A-Za-z_][\w.-]*\s*:",
            code: false,
        },
        Lang {
            exts: &["proto"],
            pattern: r"^\s*(?:message|service|enum|rpc)\s+\w",
            code: false,
        },
    ];
    langs
        .into_iter()
        .map(|l| {
            (
                l.exts,
                Regex::new(l.pattern).expect("outline pattern"),
                l.code,
            )
        })
        .collect()
});

/// Lines that look like a call or definition but are control flow.
static CONTROL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:if|else|for|foreach|while|switch|match|catch|return|do|try|new|throw|await|yield|case|sizeof|elif|except|with|loop|unless|until|when|select|defer|go|delete|using|lock)\b")
        .expect("control pattern")
});

fn lang_for(p: &Path) -> Option<(&'static Regex, bool)> {
    let ext = p.extension()?.to_str()?.to_ascii_lowercase();
    LANGS
        .iter()
        .find(|(exts, _, _)| exts.contains(&ext.as_str()))
        .map(|(_, re, code)| (re, *code))
}

/// Append `N sig` lines for every symbol in `text`; returns
/// (symbols, lines in the file). With `fold`, a `#[cfg(test)]` module
/// is one line with its symbol count.
fn outline_text(
    re: &Regex,
    code: bool,
    fold: bool,
    text: &str,
    out: &mut String,
) -> (usize, usize) {
    let mut found: Vec<(usize, usize, &str, usize)> = Vec::new();
    let mut in_fence = false;
    let mut lines = 0;
    let mut prev = "";
    let mut folded: Option<usize> = None;
    let mut hidden = 0usize;
    for (i, line) in text.lines().enumerate() {
        lines = i + 1;
        let attr = std::mem::replace(&mut prev, line.trim());
        // Markdown code fences: `# comment` inside one is not a heading.
        if !code && (line.starts_with("```") || line.starts_with("~~~")) {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !re.is_match(line) || (code && CONTROL.is_match(line)) {
            continue;
        }
        let width: usize = line
            .chars()
            .take_while(|c| c.is_whitespace())
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum();
        if let Some(w) = folded {
            if width > w {
                hidden += 1;
                if let Some(f) = found.last_mut() {
                    f.3 += 1;
                }
                continue;
            }
            folded = None;
        }
        found.push((i + 1, width, line.trim(), 0));
        if fold && attr == "#[cfg(test)]" && line.trim_start().starts_with("mod ") {
            folded = Some(width);
        }
    }
    // Nesting from indentation, in the file's own unit (2 or 4 spaces).
    let unit = found
        .iter()
        .map(|f| f.1)
        .filter(|&w| w > 0)
        .min()
        .unwrap_or(4)
        .max(1);
    for (n, width, sig, inner) in &found {
        let depth = if sig.starts_with('#') && !code {
            sig.bytes().take_while(|&b| b == b'#').count() - 1
        } else {
            (width / unit).min(4)
        };
        let sig = sig.trim_end_matches('{').trim_end();
        let _ = write!(out, "{n} {}{}", "  ".repeat(depth), clip_line(sig, MAX_SIG));
        if *inner > 0 {
            let _ = write!(out, " ({inner} symbols)");
        }
        out.push('\n');
    }
    (found.len() + hidden, lines)
}

/// Cut `s` to at most `max` bytes at a line end. Returns whether it cut.
fn cut_at_line(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let cut = crate::util::floor_boundary(s, max);
    let cut = s[..cut].rfind('\n').map_or(cut, |i| i + 1);
    s.truncate(cut);
    true
}

#[derive(Deserialize)]
pub struct OutlineArgs {
    #[serde(default = "crate::util::dot")]
    path: String,
    #[serde(default)]
    glob: Option<String>,
}

pub fn outline(app: &ToolCtx, a: OutlineArgs) -> ToolResult {
    let scope = super::Scope::new(app, &a.path)?;
    let lim = &app.cfg.limits;
    let budget = lim.max_output_chars.saturating_sub(200);
    if let Some(file) = scope.single().filter(|p| p.is_file()) {
        let (re, code) = lang_for(file).ok_or_else(|| {
            ToolError::msg("no outline for this file type; use search or read_file")
        })?;
        let text = super::fs::read_text_for_search(&app.ws.guard, file, lim.max_file_bytes)
            .ok_or_else(|| ToolError::msg("not readable here (binary, too large or hidden)"))?;
        let mut body = String::new();
        let (n, lines) = outline_text(re, code, false, &text, &mut body);
        let mut out = format!(
            "{} ({lines} lines, {n} symbols)\n",
            app.ws.guard.display_abs(file)
        );
        if cut_at_line(&mut body, budget) {
            body.push_str("[truncated; read_file the rest]\n");
        }
        out.push_str(&body);
        return Ok(out);
    }

    let wanted = super::glob_filter(a.glob.as_deref())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(lim.walk_budget_secs);
    let mut out = String::new();
    let (mut files, mut symbols) = (0usize, 0usize);
    let mut cut_short = false;
    let walker = scope
        .walker()
        .follow_links(false)
        .sort_by_file_name(std::cmp::Ord::cmp)
        .build();
    for entry in walker.flatten() {
        if entry.path_is_symlink() || !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let p = entry.path();
        if !wanted(scope.base(p), p) {
            continue;
        }
        let Some((re, code)) = lang_for(p) else {
            continue;
        };
        if out.len() >= budget || std::time::Instant::now() > deadline {
            cut_short = true;
            break;
        }
        let Some(text) = super::fs::read_text_for_search(&app.ws.guard, p, lim.max_file_bytes)
        else {
            continue;
        };
        let mut body = String::new();
        let (n, lines) = outline_text(re, code, true, &text, &mut body);
        if n == 0 {
            continue;
        }
        let _ = writeln!(out, "{} ({lines} lines)", app.ws.guard.display_abs(p));
        for line in body.lines() {
            let _ = writeln!(out, "  {line}");
        }
        files += 1;
        symbols += n;
    }
    cut_short |= cut_at_line(&mut out, budget);
    if files == 0 {
        return Ok("no symbols found (no supported source files here)".into());
    }
    let _ = write!(
        out,
        "{files} file{}, {symbols} symbols",
        if files == 1 { "" } else { "s" }
    );
    if cut_short {
        out.push_str("; truncated: narrow path or glob");
    }
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(ext: &str, src: &str) -> String {
        let (re, code) = lang_for(Path::new(&format!("x.{ext}"))).unwrap();
        let mut out = String::new();
        outline_text(re, code, false, src, &mut out);
        out
    }

    #[test]
    fn test_module_folds() {
        let (re, code) = lang_for(Path::new("x.rs")).unwrap();
        let src =
            "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() {}\n    fn c() {}\n}\nfn d() {}\n";
        let mut out = String::new();
        let (n, _) = outline_text(re, code, true, src, &mut out);
        assert_eq!(n, 5);
        assert_eq!(out, "1 fn a() {}\n3 mod tests (2 symbols)\n7 fn d() {}\n");
    }

    #[test]
    fn rust_symbols_with_nesting() {
        let o = run(
            "rs",
            "use x;\npub struct A {\n    f: u8,\n}\nimpl A {\n    pub fn new() -> Self {\n        if x() {}\n    }\n    async fn go(&self) {}\n}\npub(crate) enum E { X }\nmacro_rules! m { () => {} }\n",
        );
        assert_eq!(
            o,
            "2 pub struct A\n5 impl A\n6   pub fn new() -> Self\n9   async fn go(&self) {}\n11 pub(crate) enum E { X }\n12 macro_rules! m { () => {} }\n"
        );
    }

    #[test]
    fn python_js_go_and_markdown() {
        assert_eq!(
            run("py", "import os\nclass A:\n    def f(self):\n        if x:\n            pass\nasync def g():\n    pass\n"),
            "2 class A:\n3   def f(self):\n6 async def g():\n"
        );
        let js = run(
            "ts",
            "export class Foo {\n  constructor(a: number) {\n    if (a) {\n    }\n  }\n  async bar(): Promise<void> {\n  }\n}\nexport const add = (a, b) => a + b;\nfunction baz() {}\nexport interface I {}\n",
        );
        assert!(js.contains("1 export class Foo"), "{js}");
        assert!(js.contains("2   constructor(a: number)"), "{js}");
        assert!(js.contains("6   async bar(): Promise<void>"), "{js}");
        assert!(js.contains("9 export const add"), "{js}");
        assert!(js.contains("10 function baz()"), "{js}");
        assert!(js.contains("11 export interface I"), "{js}");
        assert!(!js.contains("if ("), "{js}");
        assert_eq!(
            run(
                "go",
                "package x\nfunc (s *S) Run() error {\n}\ntype S struct {\n}\n"
            ),
            "2 func (s *S) Run() error\n4 type S struct\n"
        );
        assert_eq!(
            run(
                "md",
                "# Title\ntext\n## Part\n```sh\n# not a heading\n```\n### Sub\n"
            ),
            "1 # Title\n3   ## Part\n7     ### Sub\n"
        );
    }

    #[test]
    fn java_and_c() {
        let j = run(
            "java",
            "package a;\npublic class Svc {\n    private final int x;\n    public Svc(int x) {\n        if (x > 0) {\n        }\n        return;\n    }\n    public static List<String> names(Map<String, Integer> m) {\n    }\n}\ninterface I {}\n",
        );
        assert_eq!(
            j,
            "2 public class Svc\n4   public Svc(int x)\n9   public static List<String> names(Map<String, Integer> m)\n12 interface I {}\n"
        );
        let c = run(
            "c",
            "#include <stdio.h>\nstruct point {\n  int x;\n};\nstatic int add(int a, int b)\n{\n  return a + b;\n}\nint main(void) {\n  if (add(1, 2)) {}\n}\nint decl(void);\n",
        );
        assert_eq!(
            c,
            "2 struct point\n5 static int add(int a, int b)\n9 int main(void)\n"
        );
    }

    #[test]
    fn unknown_type_has_no_outline() {
        assert!(lang_for(Path::new("a.bin")).is_none());
        assert!(lang_for(Path::new("Makefile")).is_none());
    }
}
