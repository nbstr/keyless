//! The scanners `blocks` reads a view with: the openers and closers of
//! blocks, the function definitions, and what follows a closed block. Each is a
//! Python pattern with lookarounds, written as a walk over the characters.

use std::collections::HashMap;

use super::redirects::py_word;
use crate::hook::shell::text::{py_space, sub};

const KEYWORDS: &[&str] = &["do", "done", "if", "fi", "case", "esac"];

fn char_at(view: &str, at: usize) -> Option<char> {
    view.get(at..).and_then(|rest| rest.chars().next())
}

fn char_before(view: &str, at: usize) -> Option<char> {
    view.get(..at).and_then(|head| head.chars().next_back())
}

/// `_BLOCK.finditer(view)`: `(mark, start, end)` of each opener and closer.
///
/// The pattern is `\{(?=\s)|(?<=[\s;])\}|\(|\)|(?<![\w$./-])(?:do|done|if|fi|
/// case|esac)(?![\w./=-])`. A brace is a group only with a space inside it,
/// as the shell reads it; each lookaround is a test on the character beside
/// the match, and the keyword alternation backtracks from `do` to `done`.
pub(super) fn marks(view: &str) -> Vec<(&str, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = char_at(view, i) {
        let found: Option<&str> = match c {
            '{' if char_at(view, i + 1).is_some_and(py_space) => Some("{"),
            '}' if char_before(view, i).is_some_and(|p| py_space(p) || p == ';') => Some("}"),
            '(' => Some("("),
            ')' => Some(")"),
            _ if !char_before(view, i).is_some_and(|p| py_word(p) || "$./-".contains(p)) => {
                KEYWORDS.iter().copied().find(|kw| {
                    view.get(i..).is_some_and(|rest| rest.starts_with(kw))
                        && !char_at(view, i + kw.len())
                            .is_some_and(|n| py_word(n) || "./=-".contains(n))
                })
            }
            _ => None,
        };
        match found {
            Some(mark) => {
                out.push((mark, i, i + mark.len()));
                i += mark.len();
            }
            None => i += c.len_utf8(),
        }
    }
    out
}

/// `_FUNCTION.finditer(view)`: `{offset of the body's "{": name}`.
///
/// The pattern is `(?:^|(?<=[\s;]))(?:function[ \t]+(NAME)(?:[ \t]*\(\s*\))?|
/// (NAME)[ \t]*\(\s*\))\s*\{`, NAME `[A-Za-z_][\w.:-]*`. The lookbehind is a
/// test on the character before a candidate start; a start that fails it is
/// passed over for the next one, as Python's scan does.
pub(super) fn function_bodies(view: &str) -> HashMap<usize, String> {
    let mut out = HashMap::new();
    let mut i = 0;
    while let Some(c) = char_at(view, i) {
        let may_start = i == 0 || char_before(view, i).is_some_and(|p| py_space(p) || p == ';');
        if may_start && let Some((name, brace)) = function_at(view, i) {
            out.insert(brace, name);
            i = brace + 1;
            continue;
        }
        i += c.len_utf8();
    }
    out
}

/// The function definition starting at byte `i`: its name and the offset of
/// its `{`.
fn function_at(view: &str, i: usize) -> Option<(String, usize)> {
    if let Some(rest) = view.get(i..).and_then(|r| r.strip_prefix("function"))
        && rest.starts_with([' ', '\t'])
    {
        let at = skip(view, i + "function".len(), |c| c == ' ' || c == '\t');
        if let Some(end) = name_end(view, at) {
            // `(?:[ \t]*\(\s*\))?` then `\s*\{`: the parentheses are optional,
            // so the brace is tried after them and, failing that, without.
            if let Some(after) = parens(view, end)
                && let Some(brace) = brace_after(view, after)
            {
                return Some((sub(view, at, end).to_owned(), brace));
            }
            if let Some(brace) = brace_after(view, end) {
                return Some((sub(view, at, end).to_owned(), brace));
            }
        }
    }
    let end = name_end(view, i)?;
    let after = parens(view, end)?;
    let brace = brace_after(view, after)?;
    Some((sub(view, i, end).to_owned(), brace))
}

/// The end of a `[A-Za-z_][\w.:-]*` starting at `i`.
fn name_end(view: &str, i: usize) -> Option<usize> {
    let first = char_at(view, i)?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    Some(skip(view, i + 1, |c| py_word(c) || ".:-".contains(c)))
}

/// `[ \t]*\(\s*\)` at `i`: the offset past it.
fn parens(view: &str, i: usize) -> Option<usize> {
    let at = skip(view, i, |c| c == ' ' || c == '\t');
    if char_at(view, at) != Some('(') {
        return None;
    }
    let at = skip(view, at + 1, py_space);
    (char_at(view, at) == Some(')')).then_some(at + 1)
}

/// `\s*\{` at `i`: the offset of the brace.
fn brace_after(view: &str, i: usize) -> Option<usize> {
    let at = skip(view, i, py_space);
    (char_at(view, at) == Some('{')).then_some(at)
}

fn skip(view: &str, mut i: usize, ok: impl Fn(char) -> bool) -> usize {
    while let Some(c) = char_at(view, i).filter(|&c| ok(c)) {
        i += c.len_utf8();
    }
    i
}

/// `_AFTER_BLOCK.match(view, at)`: is the block that closed before `at`
/// redirected or piped? The pattern is `\s*(?:\d?<\s*\S+\s*)?(?:\|(?!\|)|
/// (?:1|&)?>(?!&))`; the optional input redirect is tried first, its word
/// given back a character at a time, then left out.
pub(super) fn sent_away(view: &str, at: usize) -> bool {
    let p = skip(view, at, py_space);
    let mut lt = None;
    if char_at(view, p) == Some('<') {
        lt = Some(p + 1);
    } else if char_at(view, p).is_some_and(|c| c.is_numeric() && c.is_ascii_digit())
        && char_at(view, p + 1) == Some('<')
    {
        lt = Some(p + 2);
    }
    if let Some(after) = lt {
        let word = skip(view, after, py_space);
        let word_end = skip(view, word, |c| !py_space(c));
        if word_end > word {
            if out_at(view, skip(view, word_end, py_space)) {
                return true;
            }
            let mut k = word_end;
            while let Some(prev) = char_before(view, k) {
                k -= prev.len_utf8();
                if k <= word {
                    break;
                }
                if out_at(view, k) {
                    return true;
                }
            }
        }
    }
    out_at(view, p)
}

/// `\|(?!\|)|(?:1|&)?>(?!&)` at `q`.
fn out_at(view: &str, q: usize) -> bool {
    let b = view.as_bytes();
    match b.get(q) {
        Some(b'|') => b.get(q + 1) != Some(&b'|'),
        Some(b'1' | b'&') if b.get(q + 1) == Some(&b'>') => b.get(q + 2) != Some(&b'&'),
        Some(b'>') => b.get(q + 1) != Some(&b'&'),
        _ => false,
    }
}
