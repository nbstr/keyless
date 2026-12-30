//! The whole-environment expressions of the interpreters KL-ENV reads, matched
//! the way Python's `re` matches `env_dump._WHOLE_ENV`, by hand, because the
//! `regex` crate has no lookahead.

use crate::hook::shell::text::{from, py_space, sub};

/// Python's `\w` on a `str`: `isalnum()` or `_`.
///
/// debt: `char::is_alphanumeric` also counts Unicode's `Other_Alphabetic`
///       (some combining marks and circled letters), which Python's `\w` does
///       not, so a `\b` beside one of those reads as no boundary here and the
///       match is missed. The `regex` crate is built without its general-category
///       tables to keep the binary small.
///       Upgrade trigger: a corpus case with such a character next to `ENV`,
///       `%ENV`, `$_ENV` or `getenv`.
fn is_py_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn char_before(s: &str, at: usize) -> Option<char> {
    sub(s, 0, at).chars().next_back()
}

fn char_at(s: &str, at: usize) -> Option<char> {
    from(s, at).chars().next()
}

/// `\b` before a word character at `at`: nothing word-like precedes it.
fn boundary_before(s: &str, at: usize) -> bool {
    !char_before(s, at).is_some_and(is_py_word)
}

/// `\b` after a word character ending at `at`: nothing word-like follows it.
fn boundary_after(s: &str, at: usize) -> bool {
    !char_at(s, at).is_some_and(is_py_word)
}

/// The offset just past any Python whitespace starting at `at`.
pub(super) fn skip_space(s: &str, at: usize) -> usize {
    let rest = from(s, at);
    at + (rest.len() - rest.trim_start_matches(py_space).len())
}

/// `(?=\s*[set])` at `at`. Whitespace is never in `set`, so the only `\s*`
/// that can be followed by a member is the whole run.
fn followed_by(s: &str, at: usize, set: &str) -> bool {
    char_at(s, skip_space(s, at)).is_some_and(|c| set.contains(c))
}

/// The end of the whole-environment expression starting at `at`, trying
/// Python's alternatives in their order, which is how `re` picks one:
///
/// ```text
/// process\.env(?!\s*[.\[])  |  os\.environ(?!\s*[.\[(])  |  os\.environ\.copy\(\)
/// dict\(os\.environ\)       |  \bENV\.(?:to_h|to_a|inspect|each)  |  %ENV\b
/// \$_ENV\b                  |  \bgetenv\(\s*\)  |  System\.getenv\(\s*\)
/// ```
///
/// Each excludes the single-key form: `process.env.FOO` is one variable and is
/// KL-ENVVAR's business. `$_ENV` and a bare `getenv()` are PHP's whole
/// environment; `getenv("NAME")` is the single-key read this gate ignores.
fn expression_end(s: &str, at: usize) -> Option<usize> {
    let rest = from(s, at);
    if rest.starts_with("process.env") {
        let end = at + "process.env".len();
        if !followed_by(s, end, ".[") {
            return Some(end);
        }
    }
    if rest.starts_with("os.environ") {
        let end = at + "os.environ".len();
        if !followed_by(s, end, ".[(") {
            return Some(end);
        }
    }
    for literal in ["os.environ.copy()", "dict(os.environ)"] {
        if rest.starts_with(literal) {
            return Some(at + literal.len());
        }
    }
    if rest.starts_with("ENV.") && boundary_before(s, at) {
        let after = from(rest, "ENV.".len());
        for method in ["to_h", "to_a", "inspect", "each"] {
            if after.starts_with(method) {
                return Some(at + "ENV.".len() + method.len());
            }
        }
    }
    for literal in ["%ENV", "$_ENV"] {
        if rest.starts_with(literal) && boundary_after(s, at + literal.len()) {
            return Some(at + literal.len());
        }
    }
    if rest.starts_with("getenv(") && boundary_before(s, at) {
        let inner = skip_space(s, at + "getenv(".len());
        if char_at(s, inner) == Some(')') {
            return Some(inner + 1);
        }
    }
    if rest.starts_with("System.getenv(") {
        let inner = skip_space(s, at + "System.getenv(".len());
        if char_at(s, inner) == Some(')') {
            return Some(inner + 1);
        }
    }
    None
}

/// Byte spans of every whole-environment expression in `seg`, as `finditer`
/// finds them: leftmost first, resuming past each match.
pub(super) fn expressions(seg: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    // Every alternative holds `env` or `ENV`, so text with neither has none.
    if !seg.contains("env") && !seg.contains("ENV") {
        return out;
    }
    let mut at = 0;
    while at < seg.len() {
        if let Some(end) = expression_end(seg, at) {
            out.push((at, end));
            at = end;
        } else {
            at += char_at(seg, at).map_or(1, char::len_utf8);
        }
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "expression_tests.rs"]
mod tests;
