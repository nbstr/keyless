//! The statements whose words are arguments and name no program: the elements
//! of an array, `A=(a/b c/d)`, and the rest of a command whose argument was a
//! substitution. `git diff $(git merge-base a b) origin/main` is cut at the
//! `)`, and `origin/main` is an argument of `git`, no program. After an
//! assignment, or where the substitution IS the command, `X=$(y) ./run.sh`,
//! the word is the program. Both hold only where nothing runs the words: the
//! command before the substitution is inert, and so is every statement that
//! expands the array. This is `scripts._arguments`.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::heads::Heads;
use super::written::Stmt;
use crate::hook::shell::text::{py_strip, sub};

/// `_EXPANDED`: the name each `$NAME`, `${NAME`, `${!NAME` or `${#NAME`
/// expands.
static EXPANDED: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\$(?:\{[!#]?)?([A-Za-z_]\w*)").ok());

#[cfg(test)]
pub(super) fn pattern() -> &'static LazyLock<Option<Regex>> {
    &EXPANDED
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `_ARRAY_NAME.search(window)`, `([A-Za-z_]\w*)\+?\Z`: the array name an
/// assignment's `=(` closes on, the leftmost name start in the trailing run of
/// word characters.
fn array_name(window: &str) -> Option<&str> {
    let body = window.strip_suffix('+').unwrap_or(window);
    let run_start = body
        .char_indices()
        .rev()
        .take_while(|&(_, c)| word_char(c))
        .last()
        .map(|(i, _)| i)?;
    let run = sub(body, run_start, body.len());
    let at = run
        .char_indices()
        .find(|&(_, c)| c.is_ascii_alphabetic() || c == '_')?
        .0;
    Some(sub(run, at, run.len()))
}

/// The last `chars` characters of `text` before byte `end`.
fn window_before(text: &str, end: usize, chars: usize) -> &str {
    let head = sub(text, 0, end);
    let start = head
        .char_indices()
        .rev()
        .take(chars)
        .last()
        .map_or(head.len(), |(i, _)| i);
    sub(head, start, head.len())
}

/// `_arguments`: the indexes of the statements whose words are arguments.
pub(super) fn arguments(
    text: &str,
    view: &str,
    spans: &[(usize, usize)],
    stmts: &[Stmt<'_>],
    heads: &Heads<'_>,
) -> HashSet<usize> {
    let mut out = HashSet::new();
    if !view.contains(')') {
        return out;
    }
    let bytes = view.as_bytes();
    let starts: Vec<usize> = spans.iter().map(|&(a, _)| a).collect();
    // The `(` each `)` closes, by the `)`'s offset.
    let mut opened: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut waiting: Vec<usize> = Vec::new();
    let mut coming = 0usize;
    let mut run: Option<HashSet<String>> = None;
    for (pos, &c) in bytes.iter().enumerate() {
        if c != b'(' && c != b')' {
            continue;
        }
        while starts.get(coming).is_some_and(|&s| s <= pos) {
            // The innermost bracket around a statement is the one it belongs to.
            if let Some(&open) = waiting.last()
                && open >= 1
                && bytes.get(open - 1) == Some(&b'=')
            {
                let expanded = run.get_or_insert_with(|| {
                    let mut names = HashSet::new();
                    for stmt in stmts {
                        if stmt.text.contains('$')
                            && !heads.inert(stmt.text)
                            && let Some(re) = EXPANDED.as_ref()
                        {
                            for caps in re.captures_iter(stmt.text) {
                                if let Some(m) = caps.get(1) {
                                    names.insert(m.as_str().to_owned());
                                }
                            }
                        }
                    }
                    names
                });
                let end = open - 1;
                if let Some(name) = array_name(window_before(view, end, 64))
                    && !expanded.contains(name)
                {
                    out.insert(coming);
                }
            }
            coming += 1;
        }
        if c == b'(' {
            waiting.push(pos);
        } else if let Some(open) = waiting.pop() {
            opened.insert(pos, open);
        }
    }
    for (idx, &start) in starts.iter().enumerate() {
        let mut end = start;
        // `end = start - 1`, walked back over blanks; `None` past the start.
        let mut found: Option<usize> = None;
        while end > 0 {
            end -= 1;
            match bytes.get(end) {
                Some(b' ' | b'\t') => {}
                _ => {
                    found = Some(end);
                    break;
                }
            }
        }
        let Some(close) = found else { continue };
        let Some(&at) = opened.get(&close) else {
            continue;
        };
        if at == 0 || !bytes.get(at - 1).is_some_and(|b| b"$<>".contains(b)) {
            continue;
        }
        let Some(outer) = starts.partition_point(|&s| s < at).checked_sub(1) else {
            continue;
        };
        let Some(&outer_start) = starts.get(outer) else {
            continue;
        };
        let before = sub(text, outer_start, at - 1);
        let argument = if py_strip(before).is_empty() {
            out.contains(&outer)
        } else {
            heads.inert(before)
        };
        if argument {
            out.insert(idx);
        }
    }
    out
}
