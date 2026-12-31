//! The strings and comments of a program in a language of its own, located once
//! so a call is searched for where neither can hide it.
//!
//! Python finds them with one alternation per language, searched with
//! `finditer`; this is that alternation written as a scanner. At each character
//! the alternatives are tried in Python's order and the first that matches
//! wins; where none does, the scan moves one character on. Every closer is
//! optional, so an unterminated string runs to its end once instead of being
//! retried from each character after it.
//!
//! The alternation's lookarounds are tested by hand:
//!
//! - `(?<![$\w@{])#` (Perl, Ruby) and `(?<![\w$@%&>{-])q` (Perl) test the
//!   character before the token in the raw program, as a lookbehind does.
//! - `#(?!\[)` (PHP) tests the character after the `#`.
//! - `\*(?!/)`, `\*(?!\))` and `"(?!"")`/`'(?!'')` inside a block comment or a
//!   triple-quoted string stop the body at the first closer: the repetition
//!   cannot pass it, and the optional closer after it then takes it.

use super::argv_exec::is_word;
use super::program_source::Language;
use super::text::{Chars, py_space};

/// A string or a comment: its first character and the one past its end, as
/// code-point indices, and whether it is a comment.
pub(super) type Token = (usize, usize, bool);

/// Every string and comment of `code`, in order.
pub(super) fn tokens(language: Language, code: &Chars<'_>) -> Vec<Token> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < code.len() {
        match token_at(language, code, i) {
            Some(end) => {
                out.push((i, end, is_comment(code, i)));
                i = end;
            }
            None => i += 1,
        }
    }
    out
}

/// A token starting with one of Python's `_COMMENT` prefixes is a comment.
fn is_comment(t: &Chars<'_>, i: usize) -> bool {
    t.is(i, '#')
        || (t.is(i, '/') && (t.is(i + 1, '/') || t.is(i + 1, '*')))
        || (t.is(i, '-') && t.is(i + 1, '-'))
        || (t.is(i, '(') && t.is(i + 1, '*'))
}

fn token_at(language: Language, t: &Chars<'_>, i: usize) -> Option<usize> {
    match language {
        Language::Python => triple(t, i, '"')
            .or_else(|| triple(t, i, '\''))
            .or_else(|| quoted(t, i, '"', false))
            .or_else(|| quoted(t, i, '\'', false))
            .or_else(|| line_from(t, i, "#")),
        Language::Js => common(t, i).or_else(|| slashes(t, i)),
        Language::Perl => common(t, i)
            .or_else(|| hash(t, i))
            .or_else(|| perl_quote(t, i)),
        Language::Ruby => common(t, i)
            .or_else(|| hash(t, i))
            .or_else(|| ruby_quote(t, i)),
        Language::Php => common(t, i).or_else(|| slashes(t, i)).or_else(|| {
            if t.is(i + 1, '[') {
                None
            } else {
                line_from(t, i, "#")
            }
        }),
        Language::Opaque => quoted(t, i, '"', true)
            .or_else(|| line_from(t, i, "--"))
            .or_else(|| block(t, i, '(', ')')),
    }
}

/// Double-quoted, single-quoted and back-quoted strings, newlines allowed.
fn common(t: &Chars<'_>, i: usize) -> Option<usize> {
    quoted(t, i, '"', true)
        .or_else(|| quoted(t, i, '\'', true))
        .or_else(|| quoted(t, i, '`', true))
}

/// `q(?:[^q\\]|\\.)*q?`, where `\\.` takes any character and, unless
/// `newlines`, `[^q\\]` takes no newline.
fn quoted(t: &Chars<'_>, i: usize, q: char, newlines: bool) -> Option<usize> {
    if !t.is(i, q) {
        return None;
    }
    let mut j = i + 1;
    while let Some(c) = t.at(j) {
        if c == q {
            return Some(j + 1);
        }
        if c == '\\' {
            if t.at(j + 1).is_none() {
                break;
            }
            j += 2;
            continue;
        }
        if c == '\n' && !newlines {
            break;
        }
        j += 1;
    }
    Some(j)
}

/// Python's `"""…"""` or `'''…'''`.
fn triple(t: &Chars<'_>, i: usize, q: char) -> Option<usize> {
    if !(t.is(i, q) && t.is(i + 1, q) && t.is(i + 2, q)) {
        return None;
    }
    let mut j = i + 3;
    while let Some(c) = t.at(j) {
        if c == '\\' {
            if t.at(j + 1).is_none() {
                break;
            }
            j += 2;
            continue;
        }
        if c == q && t.is(j + 1, q) && t.is(j + 2, q) {
            return Some(j + 3);
        }
        j += 1;
    }
    Some(j)
}

/// `prefix[^\n]*`.
fn line_from(t: &Chars<'_>, i: usize, prefix: &str) -> Option<usize> {
    let n = prefix.chars().count();
    if !prefix.chars().enumerate().all(|(k, c)| t.is(i + k, c)) {
        return None;
    }
    let mut j = i + n;
    while t.at(j).is_some_and(|c| c != '\n') {
        j += 1;
    }
    Some(j)
}

/// `//[^\n]*` or `/\*(?:[^*]|\*(?!/))*(?:\*/)?`.
fn slashes(t: &Chars<'_>, i: usize) -> Option<usize> {
    line_from(t, i, "//").or_else(|| block(t, i, '/', '/'))
}

/// `open\*(?:[^*]|\*(?!close))*(?:\*close)?`.
fn block(t: &Chars<'_>, i: usize, open: char, close: char) -> Option<usize> {
    if !(t.is(i, open) && t.is(i + 1, '*')) {
        return None;
    }
    let mut j = i + 2;
    while t.at(j).is_some() {
        if t.is(j, '*') && t.is(j + 1, close) {
            return Some(j + 2);
        }
        j += 1;
    }
    Some(j)
}

/// `(?<![$\w@{])#[^\n]*`.
fn hash(t: &Chars<'_>, i: usize) -> Option<usize> {
    let refused = i
        .checked_sub(1)
        .and_then(|k| t.at(k))
        .is_some_and(|c| is_word(c) || "$@{".contains(c));
    if refused {
        return None;
    }
    line_from(t, i, "#")
}

/// `(?<![\w$@%&>{-])q[qw]?\s*` followed by a bracketed body.
fn perl_quote(t: &Chars<'_>, i: usize) -> Option<usize> {
    if !t.is(i, 'q') {
        return None;
    }
    let refused = i
        .checked_sub(1)
        .and_then(|k| t.at(k))
        .is_some_and(|c| is_word(c) || "$@%&>{-".contains(c));
    if refused {
        return None;
    }
    let mut j = i + 1;
    if t.is_in(j, "qw") {
        j += 1;
    }
    while t.at(j).is_some_and(py_space) {
        j += 1;
    }
    bracketed(t, j)
}

/// `%[wWqQ]` followed by a bracketed body.
fn ruby_quote(t: &Chars<'_>, i: usize) -> Option<usize> {
    if !(t.is(i, '%') && t.is_in(i + 1, "wWqQ")) {
        return None;
    }
    bracketed(t, i + 2)
}

/// `\{[^{}]*\}?`, `\([^()]*\)?`, `\[[^\[\]]*\]?`, `/[^/]*/?` or `\|[^|]*\|?`.
fn bracketed(t: &Chars<'_>, i: usize) -> Option<usize> {
    let open = t.at(i)?;
    let close = match open {
        '{' => '}',
        '(' => ')',
        '[' => ']',
        '/' | '|' => open,
        _ => return None,
    };
    let mut j = i + 1;
    while let Some(c) = t.at(j) {
        if c == close {
            return Some(j + 1);
        }
        if c == open {
            break;
        }
        j += 1;
    }
    Some(j)
}
