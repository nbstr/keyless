//! Values shaped like a credential that are not one: `fingerprint.py`'s
//! `_is_placeholder` and `_too_plain`. Each pattern there is anchored at both
//! ends and decomposes into prefix and suffix tests, so it is written as a walk
//! over the value, which needs no compiled automaton on a fresh process.

use std::collections::HashSet;

use super::chars::{ci_prefix, is_word, len};
use crate::hook::shell::patterns::py_isdigit;
use crate::hook::shell::text::{from, py_strip};

/// Below this many distinct characters a generic match is a word, a version
/// string or a hostname. `fingerprint._MIN_DISTINCT`.
pub const MIN_DISTINCT: usize = 8;

/// `_too_plain`.
pub fn too_plain(value: &str) -> bool {
    value.chars().collect::<HashSet<char>>().len() < MIN_DISTINCT
}

/// The words `_PLACEHOLDER` accepts whole, case-insensitively.
const WORDS: &[&str] = &[
    "changeme",
    "placeholder",
    "redacted",
    "dummy",
    "sample",
    "todo",
    "fixme",
    "none",
    "null",
    "nil",
    "true",
    "false",
    "undefined",
    "unset",
    "secret",
    "password",
    "password123",
];

/// The words `_PLACEHOLDER` accepts with any `\w` tail, case-insensitively,
/// and whether `-` joins the tail too (`your[\w-]*` against `test\w*`).
const PREFIXES: &[(&str, bool)] = &[
    ("your", true),
    ("my", true),
    ("some", true),
    ("the", true),
    ("example", false),
    ("insert", false),
    ("abc123", false),
    ("foobar", false),
    ("test", false),
    ("fake", false),
    ("keyless:", false),
];

/// `s` is `open`, then characters none of which is `close`, then `close`.
fn enclosed(s: &str, open: &str, close: char) -> bool {
    s.strip_prefix(open)
        .and_then(|rest| rest.strip_suffix(close))
        .is_some_and(|inner| !inner.contains(close))
}

/// The ASCII-letter class `[A-Za-z...]` under `re.IGNORECASE`.
fn ci_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '\u{130}' | '\u{131}' | '\u{17F}' | '\u{212A}')
}

/// `_PLACEHOLDER.match(v)`, with `v` already stripped.
fn placeholder_shape(v: &str) -> bool {
    let all = |s: &str, f: &dyn Fn(char) -> bool| s.chars().all(f);
    if len(v) >= 3 && all(v, &|c| c == 'x' || c == 'X') {
        return true;
    }
    if len(v) >= 3 && all(v, &|c| c == '.') {
        return true;
    }
    if !v.is_empty() && all(v, &|c| c == '-') {
        return true;
    }
    if enclosed(v, "<", '>') || enclosed(v, "${", '}') {
        return true;
    }
    if let Some(rest) = v.strip_prefix('$') {
        let mut chars = rest.chars();
        if chars.next().is_some_and(|c| ci_letter(c) || c == '_')
            && chars.all(|c| ci_letter(c) || c.is_ascii_digit() || c == '_')
        {
            return true;
        }
    }
    if let Some(inner) = v.strip_prefix('%').and_then(|r| r.strip_suffix('%'))
        && !inner.is_empty()
        && inner
            .chars()
            .all(|c| ci_letter(c) || c.is_ascii_digit() || c == '_')
    {
        return true;
    }
    if let Some(inner) = v.strip_prefix("{{").and_then(|r| r.strip_suffix("}}"))
        && !inner.contains('}')
    {
        return true;
    }
    if WORDS
        .iter()
        .any(|w| ci_prefix(v, w).is_some_and(|n| n == v.len()))
    {
        return true;
    }
    for (word, dash) in PREFIXES {
        if let Some(n) = ci_prefix(v, word)
            && from(v, n)
                .chars()
                .all(|c| is_word(c) || (*dash && c == '-'))
        {
            return true;
        }
    }
    if let Some(n) = v.strip_prefix('[').and_then(|r| ci_prefix(r, "keyless:")) {
        let rest = from(v, 1 + n);
        if rest
            .strip_suffix(']')
            .is_some_and(|inner| !inner.contains(']'))
        {
            return true;
        }
    }
    // `(?-i:\[[A-Z][A-Z0-9 _-]*\])`: a bracketed label, capitals only.
    if let Some(inner) = v.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let mut chars = inner.chars();
        if chars.next().is_some_and(|c| c.is_ascii_uppercase())
            && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || " _-".contains(c))
        {
            return true;
        }
    }
    false
}

/// `_LOOKS_LIKE_PATH.match(v)`: `/`, `./`, `../`, `~/`, or a drive letter.
fn looks_like_path(v: &str) -> bool {
    if v.starts_with('/') || v.starts_with("./") || v.starts_with("../") || v.starts_with("~/") {
        return true;
    }
    let b = v.as_bytes();
    matches!(b, [d, b':', b'\\', ..] if d.is_ascii_alphabetic())
}

/// `_SUBSTITUTION.sub("", v)`: every `${…}` and `[keyless:…]` removed, left
/// to right, each search resuming after the last removal.
fn without_substitutions(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        let rest = from(v, i);
        let span = if rest.starts_with("${") {
            rest.find('}').map(|end| end + 1)
        } else if rest.starts_with("[keyless:") {
            rest.find(']').map(|end| end + 1)
        } else {
            None
        };
        if let Some(n) = span {
            i += n;
            continue;
        }
        let Some(c) = rest.chars().next() else { break };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// `_is_placeholder`.
pub fn is_placeholder(value: &str) -> bool {
    let v = py_strip(value);
    if v.is_empty() || len(v) < 8 {
        return true;
    }
    if placeholder_shape(v) || looks_like_path(v) {
        return true;
    }
    let stripped = without_substitutions(v);
    if stripped != v && is_placeholder(&stripped) {
        return true;
    }
    v.chars().all(py_isdigit)
}
