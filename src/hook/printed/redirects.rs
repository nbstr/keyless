//! What a statement does with its output: sends it to a file, keeps it to an
//! exit code, or keeps only the NAME of each `NAME=value` line.

use std::sync::LazyLock;

use regex::Regex;

use crate::hook::shell::patterns::SPACE;
use crate::hook::shell::text::sub;
use crate::hook::shell::{tokens, words};

/// The targets that are the transcript anyway.
const SCREEN: &[&str] = &["/dev/stdout", "/dev/stderr", "/dev/tty"];

const GREPS: &[&str] = &["grep", "egrep", "fgrep", "rg"];

fn compiled(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

/// `_QUIET_GREP`, Python's `$` spelled `\n?$`.
static QUIET_GREP: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compiled(
        r"^(?:-[A-Za-z]*[qclL][A-Za-z]*|--quiet|--silent|--count|--files-with(?:out)?-match(?:es)?)\n?$",
    )
});
/// `_DUPLICATION`: `2>&1` and `>&2` move a descriptor and leave the output on
/// the transcript.
static DUPLICATION: LazyLock<Option<Regex>> =
    LazyLock::new(|| compiled(&format!(r"\d*>&[{SPACE}]*(?:\d+|-)")));
static CUT_EQUALS: LazyLock<Option<Regex>> =
    LazyLock::new(|| compiled(&format!(r#"-d[{SPACE}]*['"]?="#)));
/// `-f\s*1(?![\d,-])`, the lookahead spelled as what may follow instead.
static CUT_FIRST: LazyLock<Option<Regex>> =
    LazyLock::new(|| compiled(&format!(r"-f[{SPACE}]*1(?:[^\d,\-]|$)")));
static SED_BACKREF: LazyLock<Option<Regex>> = LazyLock::new(|| compiled(r"&|\\\d"));
static AWK_EQUALS: LazyLock<Option<Regex>> =
    LazyLock::new(|| compiled(&format!(r#"-F[{SPACE}]*['"]?="#)));
static AWK_PRINT_FIRST: LazyLock<Option<Regex>> =
    LazyLock::new(|| compiled(&format!(r"print[{SPACE}]+\$1[{SPACE}]*[;}}]")));

fn found(pattern: &LazyLock<Option<Regex>>, text: &str) -> bool {
    pattern.as_ref().is_some_and(|r| r.is_match(text))
}

/// The spans of every `_DUPLICATION` match in `view`.
pub(super) fn duplications(view: &str) -> Vec<(usize, usize)> {
    DUPLICATION
        .as_ref()
        .map(|r| r.find_iter(view).map(|m| (m.start(), m.end())).collect())
        .unwrap_or_default()
}

/// `_STDOUT.match(tok).group(1)`: the target a stdout redirect token holds, or
/// `None` when the token is no stdout redirect. The pattern is
/// `^(?:1|&)?>(?:>|\|)?(?!&)(.*)$`.
fn stdout_target(tok: &str) -> Option<&str> {
    let b = tok.as_bytes();
    let at = usize::from(matches!(b.first(), Some(b'1' | b'&')));
    if b.get(at) != Some(&b'>') {
        return None;
    }
    let mut rest = at + 1;
    match b.get(rest) {
        // `>>` or `>|`, unless `&` follows: then the regex gives the second
        // character back, and `(.*)` starts with it.
        Some(b'>' | b'|') => {
            if b.get(rest + 1) != Some(&b'&') {
                rest += 1;
            }
        }
        Some(b'&') => return None,
        _ => {}
    }
    let target = sub(tok, rest, tok.len());
    // `(.*)$`: no newline but one that ends the token.
    let target = target.strip_suffix('\n').unwrap_or(target);
    (!target.contains('\n')).then_some(target)
}

/// `_redirected`: is this statement's standard output sent somewhere other
/// than the transcript?
pub(super) fn redirected(stmt: &str) -> bool {
    let toks: Vec<&str> = words(stmt)
        .into_iter()
        .map(|(a, b)| sub(stmt, a, b))
        .collect();
    for (k, tok) in toks.iter().enumerate() {
        if let Some(target) = stdout_target(tok) {
            let target = if target.is_empty() {
                toks.get(k + 1).copied().unwrap_or("")
            } else {
                target
            };
            return !SCREEN.contains(&target.trim_matches(['\'', '"']));
        }
    }
    false
}

/// `_quiet`: a grep that prints no line it matched.
pub(super) fn quiet(stmt: &str, head: &str) -> bool {
    GREPS.contains(&head) && tokens(stmt).iter().any(|t| found(&QUIET_GREP, t))
}

/// `_drops_values`: a stage that keeps the NAME of each `NAME=value` line and
/// nothing else.
pub(super) fn drops_values(stmt: &str, head: &str) -> bool {
    match head {
        "cut" => found(&CUT_EQUALS, stmt) && found(&CUT_FIRST, stmt),
        // `&` and `\1` in the replacement put the value back.
        "sed" => stmt.contains("=.*") && !found(&SED_BACKREF, stmt),
        "awk" | "gawk" => {
            found(&AWK_EQUALS, stmt) && found(&AWK_PRINT_FIRST, stmt) && !other_field(stmt)
        }
        _ => false,
    }
}

/// `re.search(r"\$(?!1\b)[\w(]", stmt)`: a field or an expression other than
/// `$1`.
fn other_field(stmt: &str) -> bool {
    let chars: Vec<char> = stmt.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c != '$' {
            continue;
        }
        let Some(&next) = chars.get(i + 1) else {
            continue;
        };
        if next == '1' && !chars.get(i + 2).is_some_and(|&c| py_word(c)) {
            continue;
        }
        if py_word(next) || next == '(' {
            return true;
        }
    }
    false
}

/// Python's `\w` on a `str`.
pub(super) fn py_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}
