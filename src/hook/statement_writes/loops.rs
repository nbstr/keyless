//! A `for` or `select` loop that only reads the words it iterates:
//! `hooks/keyless_hooks/loops.py`, where the reasoning is argued.
//!
//! The loop is a reader exactly when every other statement of the call that
//! uses its variable is a reader that redirects nowhere through it.

use regex::Regex;

use super::statement::Statement;
use crate::hook::shell::text::sub;
use crate::hook::shell::words;

/// `loop_variable`: the variable of `for NAME in …` or `select NAME in …`.
#[must_use]
pub fn loop_variable(head: &str, stmt: &str) -> Option<String> {
    if head != "for" && head != "select" {
        return None;
    }
    let toks: Vec<&str> = words(stmt)
        .into_iter()
        .take(3)
        .map(|(a, b)| sub(stmt, a, b))
        .collect();
    let name = *toks.get(1)?;
    let mut chars = name.chars();
    let first = chars.next()?;
    let is_name = (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    (is_name && toks.get(2) == Some(&"in")).then(|| name.to_owned())
}

/// `reads_its_list`: does the statement at `index` only read its word list?
#[must_use]
pub fn reads_its_list(index: usize, statements: &[Statement]) -> bool {
    let Some(this) = statements.get(index) else {
        return false;
    };
    let Some(name) = loop_variable(&this.head, &this.text) else {
        return false;
    };
    let Ok(using) = Regex::new(&format!(r"\$(?:\{{{name}\}}|{name})(?:[^A-Za-z0-9_]|$)")) else {
        return false;
    };
    statements.iter().enumerate().all(|(k, stmt)| {
        k == index
            || !using.is_match(&stmt.text)
            || (stmt.reader && !stmt.redirected.iter().any(|target| using.is_match(target)))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "loops_tests.rs"]
mod tests;
