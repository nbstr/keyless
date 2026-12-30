//! The patterns [`super::process_calls`] and [`super::call_arguments`] search a
//! program with, as the Python pack's `process_calls` and `call_arguments`
//! spell them, each lookaround removed and tested by hand in [`behind`].
//!
//! Three rewrites cover every lookaround there:
//!
//! - A lookahead `(?=\()` or `(?=\[)` that ends a pattern is consumed instead,
//!   and the match's end is taken one character back. Nothing follows it in the
//!   pattern, so requiring the character and looking at it accept the same
//!   texts, and the search resumes where Python's does.
//! - A lookbehind `(?<![\w…])` at a pattern's start is a test of the character
//!   before the match. Each of these patterns can match at a given start in one
//!   way only (every repetition is followed by a character it cannot hold), so
//!   the leftmost lookaround-free match is Python's candidate at that start, and
//!   a refused start is retried further on, as `finditer` retries.
//! - A negative lookahead after a pattern's last element is a test of the text
//!   after the match; the same one-way argument makes backtracking unable to
//!   find another match at that start.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::argv_exec::is_word;
use super::patterns::{Pattern, SPACE};
use super::text::from;

macro_rules! pattern {
    ($name:ident, $re:expr) => {
        pub(super) static $name: Pattern = LazyLock::new(|| Regex::new(&$re).ok());
    };
}

// `(?<!\w)` + `(?=\()`.
pattern!(
    CALL_PY,
    format!(
        r"(?:system|popen|Popen|check_output|check_call|getoutput|getstatusoutput|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|create_subprocess_(?:shell|exec)|(?:subprocess|pty)[{SPACE}]*\.[{SPACE}]*(?:run|call|spawn))[{SPACE}]*\("
    )
);
// `(?<![\w$])` + `(?=\()`; the `exec` alternative also refuses a `.` before.
pattern!(
    CALL_JS,
    format!(r"(execSync|execFileSync|execFile|spawnSync|spawn|exec)[{SPACE}]*\(")
);
// `(?<![\w$@%&>{:-])` + `(?!\s*(?:=>|\}))`.
pattern!(CALL_PERL, r"(?:system|exec|readpipe|open[23]?)\b");
// `(?<![\w$@:.])` + `(?![?!:]|\s*=)`.
pattern!(
    CALL_RUBY,
    format!(
        r"(?:(?:Kernel|Process|IO|PTY|Open3)[{SPACE}]*\.[{SPACE}]*)?(?:system|exec|spawn|popen[23]?e?|capture[23]e?)\b"
    )
);
// `(?<![\w$>:])` + `(?=\()`.
pattern!(
    CALL_PHP,
    format!(r"(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)[{SPACE}]*\(")
);
pattern!(
    CALL_OPAQUE,
    format!(r"\bdo[{SPACE}]+shell[{SPACE}]+script\b")
);
// `(?=\()`.
pattern!(
    JS_RUNTIME,
    format!(
        r"\b(?:Deno[{SPACE}]*\.[{SPACE}]*(?:Command|run)|Bun[{SPACE}]*\.[{SPACE}]*spawn(?:Sync)?)[{SPACE}]*\("
    )
);
pattern!(
    PY_MODULE,
    format!(r"\bsubprocess[{SPACE}]+as[{SPACE}]+(\w+)")
);
pattern!(
    PY_NAMES,
    format!(r"\bfrom[{SPACE}]+subprocess[{SPACE}]+import[{SPACE}]+\(?([\w{SPACE},]+)")
);
// The first alternative carries `(?<!\w)`. It refuses only a start inside a
// word, where the second alternative's `\b` cannot match either.
pattern!(
    JS_MODULE,
    format!(
        r#"(\w+)[{SPACE}]*=[{SPACE}]*(?:await[{SPACE}]+)?(?:require|import)[{SPACE}]*\([{SPACE}]*['"](?:node:)?child_process['"]|\bimport[{SPACE}]+(?:\*[{SPACE}]*as[{SPACE}]+)?(\w+)[{SPACE}]+from[{SPACE}]+['"](?:node:)?child_process['"]"#
    )
);
// `(?=\()`.
pattern!(
    JS_INLINE,
    format!(r#"child_process(?:['"][{SPACE}]*\)+)?[{SPACE}]*\.[{SPACE}]*exec[{SPACE}]*\("#)
);
// `(?<![\w$@%&>{-])`.
pattern!(QUOTED_PERL, format!(r"qx[{SPACE}]*([^\w{SPACE},;=)}}])"));
pattern!(QUOTED_RUBY, format!(r"%x([^\w{SPACE}])"));
// `(?<![\w$])`.
pattern!(QUOTED_JS, r"\$(`)");
// `(?<![\w$.])` + `(?=\()`.
pattern!(
    CALLED,
    format!(r"(\w+)(?:[{SPACE}]*\.[{SPACE}]*(run|call|exec))?[{SPACE}]*\(")
);
// `(?=\[)`.
pattern!(ARGV_LIST, format!(r"\b(?:args|cmd)[{SPACE}]*:[{SPACE}]*\["));
// `(?<![\w$.])` + `(?![=>~])`.
pattern!(ASSIGNED, format!(r"[$@]?([A-Za-z_]\w*)[{SPACE}]*="));
pattern!(
    REPEATS_ARGV0,
    r"^(?:(?:exec|spawn)[lv]p?e?|posix_spawnp?)\z"
);
pattern!(
    NAME,
    format!(r"^[{SPACE}]*[*$@\\.]*([A-Za-z_]\w*)[{SPACE}]*\z")
);

/// Every pattern, for the test that holds them all compilable.
#[cfg(test)]
pub(super) fn all() -> [&'static Pattern; 19] {
    [
        &CALL_PY,
        &CALL_JS,
        &CALL_PERL,
        &CALL_RUBY,
        &CALL_PHP,
        &CALL_OPAQUE,
        &JS_RUNTIME,
        &PY_MODULE,
        &PY_NAMES,
        &JS_MODULE,
        &JS_INLINE,
        &QUOTED_PERL,
        &QUOTED_RUBY,
        &QUOTED_JS,
        &CALLED,
        &ARGV_LIST,
        &ASSIGNED,
        &REPEATS_ARGV0,
        &NAME,
    ]
}

/// One match: its captures, and the end Python's match has, which is short of
/// the regex's by the lookahead character it consumed.
pub(super) struct Found<'t> {
    pub caps: Captures<'t>,
    pub start: usize,
    pub end: usize,
}

/// The character before byte `at`.
pub(super) fn before(text: &str, at: usize) -> Option<char> {
    text.get(..at).and_then(|s| s.chars().next_back())
}

/// Every match of `rx` in `text` as Python's `finditer` finds it.
///
/// `refuses` is the lookbehind: `None` for a pattern with none, else the
/// characters besides word characters that may not precede a match. `ahead`
/// rejects a candidate a lookahead would. `consumed` is how many bytes at the
/// end of a match stand for a lookahead the regex consumed.
///
/// A refused start is retried at the next start whose preceding character is
/// not a word character: every start between has one before it, which the
/// lookbehind refuses, so skipping them is exact and keeps a long word from
/// being rescanned once per character.
pub(super) fn behind<'t>(
    rx: &Regex,
    text: &'t str,
    refuses: Option<&str>,
    consumed: usize,
    ahead: impl Fn(&Captures<'t>, usize) -> bool,
) -> Vec<Found<'t>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos <= text.len() {
        let Some(caps) = rx.captures_at(text, pos) else {
            break;
        };
        let Some(m) = caps.get(0) else { break };
        let (start, end) = (m.start(), m.end().saturating_sub(consumed));
        let behind_ok = refuses
            .is_none_or(|set| !before(text, start).is_some_and(|c| is_word(c) || set.contains(c)));
        if behind_ok && ahead(&caps, end) {
            pos = if end > start {
                end
            } else {
                end + char_len(text, end)
            };
            out.push(Found { caps, start, end });
            continue;
        }
        let mut next = start + char_len(text, start);
        while refuses.is_some() && next < text.len() && before(text, next).is_some_and(is_word) {
            next += char_len(text, next);
        }
        pos = next;
    }
    out
}

fn char_len(s: &str, at: usize) -> usize {
    from(s, at).chars().next().map_or(1, char::len_utf8)
}

/// `_ASSIGNED.finditer(view)`, Python's
/// `(?<![\w$.])[$@]?([A-Za-z_]\w*)\s*=(?![=>~])`: each name, with the byte
/// offset just past its `=`.
pub(super) fn assigned(view: &str) -> Vec<(&str, usize)> {
    let Some(rx) = super::patterns::re(&ASSIGNED) else {
        return Vec::new();
    };
    behind(rx, view, Some("$."), 0, |_, end| {
        !from(view, end)
            .chars()
            .next()
            .is_some_and(|c| "=>~".contains(c))
    })
    .into_iter()
    .filter_map(|f| f.caps.get(1).map(|name| (name.as_str(), f.end)))
    .collect()
}

/// Python's `\s*` from byte `at`: the offset of the first other character.
pub(super) fn skip_spaces(text: &str, at: usize) -> usize {
    let rest = from(text, at);
    at + (rest.len() - rest.trim_start_matches(super::text::py_space).len())
}
