//! A credential VALUE, or a reference to one: `fingerprint.py`'s
//! `_is_reference` and its helpers, and `_one_line`. Each test reads the
//! characters AROUND the value, never its randomness; the Python module holds
//! the reasoning and the residual class none of them separates.

use super::chars::{after, before, len};
use crate::hook::shell::patterns::py_isdigit;
use crate::hook::shell::text::sub;

/// The namespaces a QUOTED member path may be read against. `_QUOTED_REF_HEADS`.
const QUOTED_REF_HEADS: &[&str] = &[
    "secrets", "vars", "env", "github", "inputs", "needs", "steps", "job", "jobs", "matrix",
    "runner", "strategy", "var", "local", "locals", "data", "module", "each", "path", "values",
    "release", "chart", "process", "os", "environ", "config", "settings", "self", "this", "props",
    "state", "ctx", "context",
];

/// `_SEGMENT.match(part)`: `[A-Za-z_$][A-Za-z0-9_$]*`.
fn segment(part: &str) -> bool {
    let mut chars = part.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// `_is_member_path`.
fn is_member_path(value: &str) -> bool {
    if !value.contains('.') {
        return false;
    }
    let parts: Vec<&str> = value.split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return false;
    }
    if parts.iter().any(|p| len(p) > 40 || !segment(p)) {
        return false;
    }
    let head = parts.first().copied().unwrap_or_default();
    len(head) <= 24 && !head.chars().any(py_isdigit)
}

/// `_ENV_NAME.match(value)`: capitals and digits joined by single underscores,
/// at least one, and one optional trailing `.`.
fn env_name(value: &str) -> bool {
    let body = value.strip_suffix('.').unwrap_or(value);
    let up = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    body.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && body.contains('_')
        && body
            .split('_')
            .all(|piece| !piece.is_empty() && piece.chars().all(up))
}

/// `_is_reference(text, start, end)`, over byte offsets.
pub fn is_reference(text: &str, start: usize, end: usize) -> bool {
    let value = sub(text, start, end);
    if value.contains("$(") || value.contains('`') {
        return true;
    }
    if env_name(value) {
        return true;
    }
    let quoted = before(text, start).is_some_and(|c| "\"'`".contains(c));
    if !quoted && after(text, end).is_some_and(|c| "(,)".contains(c)) {
        return true;
    }
    if !is_member_path(value) {
        return false;
    }
    if !quoted {
        return true;
    }
    let head = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    QUOTED_REF_HEADS.contains(&head.as_str())
}

/// `_one_line(text, keyword_start, value_start, value_end)`.
pub fn one_line(text: &str, keyword_start: Option<usize>, start: usize, end: usize) -> bool {
    if sub(text, start, end).contains('\n') {
        return false;
    }
    keyword_start.is_none_or(|k| !sub(text, k, start).contains('\n'))
}
