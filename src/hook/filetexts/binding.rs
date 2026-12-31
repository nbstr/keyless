//! `bind_names`: the variables a text assigns ONCE, to one word, put in place
//! of their references — `ENV_FILE="$ROOT/<file>"` far above `cat "$ENV_FILE"`.
//!
//! Python's two patterns hold a lookbehind (`_ANY_BINDING`) and a lookahead
//! after a backtracking value (`_BINDING`), so both are scanners here, written
//! to find exactly the matches `re.finditer` finds.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Captures, Regex};

static NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)").ok());

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// A `[A-Za-z_]\w*` name starting at byte `at`, as its end.
fn name_end(text: &str, at: usize) -> Option<usize> {
    let rest = text.get(at..)?;
    let first = rest.chars().next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    Some(
        rest.char_indices()
            .find(|&(_, c)| !word_char(c))
            .map_or(text.len(), |(i, _)| at + i),
    )
}

/// `_ANY_BINDING` counts: `(?<![\w$])([A-Za-z_]\w*)\+?=` per name.
fn binding_counts(text: &str) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    let mut p = 0;
    while p < text.len() {
        let before_ok = text
            .get(..p)
            .and_then(|b| b.chars().next_back())
            .is_none_or(|c| !word_char(c) && c != '$');
        if before_ok
            && text.is_char_boundary(p)
            && let Some(end) = name_end(text, p)
        {
            let after = text.get(end..).unwrap_or_default();
            let eq = after.strip_prefix('+').unwrap_or(after);
            if eq.starts_with('=') {
                *counts
                    .entry(text.get(p..end).unwrap_or_default().to_owned())
                    .or_default() += 1;
                p = end + (after.len() - eq.len()) + 1;
                continue;
            }
        }
        p += text
            .get(p..)
            .and_then(|r| r.chars().next())
            .map_or(1, char::len_utf8);
    }
    counts
}

/// `bind_names`: a function putting a value in place of each variable `text`
/// assigns ONCE, to one word.
pub fn bind_names(text: &str) -> impl Fn(&str) -> String + use<> {
    let counts = binding_counts(text);
    let values: HashMap<String, String> = bindings(text)
        .into_iter()
        .filter(|(name, _)| counts.get(name) == Some(&1))
        .map(|(name, value)| (name, value.trim_matches(['"', '\'']).to_owned()))
        .collect();
    move |stmt: &str| {
        if values.is_empty() {
            return stmt.to_owned();
        }
        let Some(re) = NAME.as_ref() else {
            return stmt.to_owned();
        };
        re.replace_all(stmt, |m: &Captures<'_>| {
            let name = m.get(1).or_else(|| m.get(2)).map_or("", |g| g.as_str());
            values
                .get(name)
                .cloned()
                .unwrap_or_else(|| m.get(0).map_or("", |g| g.as_str()).to_owned())
        })
        .into_owned()
    }
}

/// One `(?:^|[;&|({])` prefix tried at `p`: the offsets the rest of the
/// pattern may start at, zero-width first, as Python tries the alternation.
fn prefix_starts(text: &str, p: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if p == 0 || text.get(..p).is_some_and(|b| b.ends_with('\n')) {
        out.push(p);
    }
    if text
        .get(p..)
        .and_then(|r| r.chars().next())
        .is_some_and(|c| ";&|({".contains(c))
    {
        out.push(p + 1);
    }
    out
}

/// `(?=[ \t]*(?:$|[;&|#]))` under `re.M`.
fn ends_binding(rest: &str) -> bool {
    let after = rest.trim_start_matches([' ', '\t']);
    after.is_empty() || after.starts_with(['\n', ';', '&', '|', '#'])
}

/// The value alternatives at `at`, in Python's order, each with every length
/// backtracking would try: the end of the first one the lookahead accepts.
fn value_end(text: &str, at: usize) -> Option<usize> {
    let rest = text.get(at..)?;
    for quote in ['"', '\''] {
        if let Some(inner) = rest.strip_prefix(quote) {
            let bad = |c: char| {
                c == quote
                    || c.is_whitespace()
                    || ('\x1c'..='\x1f').contains(&c)
                    || (quote == '"' && "`()".contains(c))
            };
            let len = inner.find(bad).unwrap_or(inner.len());
            if inner.get(len..).is_some_and(|r| r.starts_with(quote)) {
                let end = at + 1 + len + 1;
                if ends_binding(text.get(end..).unwrap_or_default()) {
                    return Some(end);
                }
            }
        }
    }
    let bare =
        |c: char| !(c.is_whitespace() || ('\x1c'..='\x1f').contains(&c) || "\"'`();&|".contains(c));
    let ends: Vec<usize> = rest
        .char_indices()
        .take_while(|&(_, c)| bare(c))
        .map(|(i, c)| at + i + c.len_utf8())
        .collect();
    ends.into_iter()
        .rev()
        .find(|&end| ends_binding(text.get(end..).unwrap_or_default()))
}

/// The rest of `_BINDING` from `at`: `[ \t]*`, an optional
/// `export|local|readonly`, a name, `=`, a value. (name, value, end).
fn binding_at(text: &str, at: usize) -> Option<(String, String, usize)> {
    let rest = text.get(at..)?;
    let at = at + (rest.len() - rest.trim_start_matches([' ', '\t']).len());
    let mut tries = Vec::new();
    for keyword in ["export", "local", "readonly"] {
        let Some(after) = text.get(at..).and_then(|r| r.strip_prefix(keyword)) else {
            continue;
        };
        let gap = after.len() - after.trim_start_matches([' ', '\t']).len();
        if gap > 0 {
            tries.push(at + keyword.len() + gap);
        }
    }
    tries.push(at);
    for start in tries {
        let Some(end) = name_end(text, start) else {
            continue;
        };
        if !text.get(end..).is_some_and(|r| r.starts_with('=')) {
            continue;
        }
        if let Some(value_stop) = value_end(text, end + 1) {
            let name = text.get(start..end)?.to_owned();
            let value = text.get(end + 1..value_stop)?.to_owned();
            return Some((name, value, value_stop));
        }
    }
    None
}

/// `_BINDING.finditer(text)`: (name, value) for each match, in order.
fn bindings(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p <= text.len() {
        let found = prefix_starts(text, p)
            .into_iter()
            .find_map(|start| binding_at(text, start));
        if let Some((name, value, end)) = found {
            out.push((name, value));
            p = if end > p { end } else { p + 1 };
            continue;
        }
        p += text
            .get(p..)
            .and_then(|r| r.chars().next())
            .map_or(1, char::len_utf8);
    }
    out
}
