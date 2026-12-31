//! A script's own variables, put back where it uses them: `ENV_FILE="$ROOT/
//! <file>"` far above `cat "$ENV_FILE"`.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::hook::shell::patterns::SPACE;

/// `_BINDING` without its closing lookahead `(?=[ \t]*(?:$|[;&|#]))`, which
/// [`ends_binding`] tests at each match's end.
static BINDING: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?m)(?:^|[;&|({{])[ \t]*(?:export[ \t]+|local[ \t]+|readonly[ \t]+)?([A-Za-z_]\w*)=("[^"{SPACE}`()]*"|'[^'{SPACE}]*'|[^{SPACE}"'`();&|]+)"#
    ))
    .ok()
});
/// `_ANY_BINDING` without its lookbehind `(?<![\w$])`, which [`starts_word`]
/// tests at each match's start.
static ANY_BINDING: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"([A-Za-z_]\w*)\+?=").ok());
static NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)").ok());

/// A function putting a value in place of each variable a script assigns
/// ONCE, to one word.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binder {
    values: HashMap<String, String>,
}

impl Binder {
    /// `stmt` with each bound variable replaced by its value.
    #[must_use]
    pub fn apply(&self, stmt: &str) -> String {
        if self.values.is_empty() {
            return stmt.to_owned();
        }
        let Some(name) = NAME.as_ref() else {
            return stmt.to_owned();
        };
        name.replace_all(stmt, |c: &Captures<'_>| {
            let key = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
            self.values
                .get(key)
                .cloned()
                .unwrap_or_else(|| c.get(0).map_or("", |m| m.as_str()).to_owned())
        })
        .into_owned()
    }
}

/// `bind_names`: the variables `text` assigns ONCE, to one word. The value may
/// hold another variable, since a protected basename is read off its end.
#[must_use]
pub fn bind_names(text: &str) -> Binder {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for name in each_match(&ANY_BINDING, text, starts_word) {
        *counts.entry(name.0).or_default() += 1;
    }
    let mut values = HashMap::new();
    for (name, value) in each_match(&BINDING, text, ends_binding)
        .into_iter()
        .map(|(n, v)| (n, v.unwrap_or("")))
    {
        if counts.get(name) == Some(&1) {
            values.insert(name.to_owned(), value.trim_matches(['"', '\'']).to_owned());
        }
    }
    Binder { values }
}

/// `(group 1, group 2)` of every match Python's `finditer` finds: a match
/// whose start or end fails `holds` is passed over for the next start.
fn each_match<'t>(
    pattern: &LazyLock<Option<Regex>>,
    text: &'t str,
    holds: fn(&str, usize, usize) -> bool,
) -> Vec<(&'t str, Option<&'t str>)> {
    let mut out = Vec::new();
    let Some(re) = pattern.as_ref() else {
        return out;
    };
    let mut at = 0;
    while at <= text.len() {
        let Some(c) = re.captures_at(text, at) else {
            break;
        };
        let Some(whole) = c.get(0) else {
            break;
        };
        if holds(text, whole.start(), whole.end()) {
            if let Some(name) = c.get(1) {
                out.push((name.as_str(), c.get(2).map(|m| m.as_str())));
            }
            at = if whole.end() > whole.start() {
                whole.end()
            } else {
                whole.end() + 1
            };
        } else {
            at = whole.start()
                + text
                    .get(whole.start()..)
                    .and_then(|r| r.chars().next())
                    .map_or(1, char::len_utf8);
        }
    }
    out
}

/// `(?<![\w$])` at `start`.
fn starts_word(text: &str, start: usize, _end: usize) -> bool {
    !text
        .get(..start)
        .and_then(|h| h.chars().next_back())
        .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$')
}

/// `(?=[ \t]*(?:$|[;&|#]))` at `end`, `$` under `(?m)`: the end, or a newline.
fn ends_binding(text: &str, _start: usize, end: usize) -> bool {
    let rest = text.get(end..).unwrap_or("");
    let rest = rest.trim_start_matches([' ', '\t']);
    match rest.chars().next() {
        None => true,
        Some(c) => c == '\n' || ";&|#".contains(c),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "binding_tests.rs"]
mod tests;
