//! The pieces of a here-document the lexer in [`super::heredoc_lex`] reads
//! word by word: the delimiter after an operator, a bracketed expansion it
//! steps over, and the line that ends a body.

use super::text::{Chars, py_strip};

/// Characters that end an unquoted delimiter word.
/// A backtick ends a word too: in `` `cat <<EOF` `` it closes the substitution.
const WORD_END: &str = " \t\n;&|()<>`";

/// True when the code points of `t` from `k` spell `s`.
pub(super) fn at(t: &Chars<'_>, k: usize, s: &str) -> bool {
    s.chars().enumerate().all(|(d, c)| t.is(k + d, c))
}

/// The first code point at or after `from` that is `c`.
pub(super) fn find(t: &Chars<'_>, c: char, from: usize) -> Option<usize> {
    (from..t.len()).find(|&k| t.is(k, c))
}

/// The whole physical line holding code point `i`.
pub(super) fn line_at(t: &Chars<'_>, i: usize) -> String {
    let start = (0..i).rev().find(|&k| t.is(k, '\n')).map_or(0, |k| k + 1);
    let end = find(t, '\n', i).unwrap_or(t.len());
    t.slice(start, end).to_owned()
}

/// `(tag, quoted, end)` for the here-document operator at `i`, or `None`.
///
/// The delimiter is a whole shell word with its quotes removed, exactly as the
/// shell reads it; any quote or backslash in it makes the body literal. Inside
/// backticks an escaped one opens or closes a NESTED substitution, so there it
/// ends the word as a bare one does.
pub(super) fn opener_word(
    t: &Chars<'_>,
    i: usize,
    in_backticks: bool,
) -> Option<(String, bool, usize)> {
    let n = t.len();
    let mut j = i + 2;
    if t.is(j, '-') {
        j += 1;
    }
    while t.is_in(j, " \t") {
        j += 1;
    }
    let mut tag = String::new();
    let mut quoted = false;
    while j < n && !t.is_in(j, WORD_END) {
        if t.is(j, '\'') {
            let k = find(t, '\'', j + 1).unwrap_or(n);
            tag.push_str(t.slice(j + 1, k));
            quoted = true;
            j = k + 1;
            continue;
        }
        if t.is(j, '"') {
            let mut k = j + 1;
            while k < n && !t.is(k, '"') {
                if t.is(k, '\\') && k + 1 < n {
                    tag.extend(t.at(k + 1));
                    k += 2;
                    continue;
                }
                tag.extend(t.at(k));
                k += 1;
            }
            quoted = true;
            j = k + 1;
            continue;
        }
        if t.is(j, '\\') {
            if in_backticks && at(t, j, "\\`") {
                break;
            }
            quoted = true;
            if j + 1 < n {
                tag.extend(t.at(j + 1));
            }
            j += 2;
            continue;
        }
        tag.extend(t.at(j));
        j += 1;
    }
    if tag.is_empty() || tag.contains('\n') {
        return None;
    }
    Some((tag, quoted, j.min(n)))
}

/// Past the `]` or `}` closing the bracket at `j`: `$[ … ]` arithmetic and a
/// `${ … }` expansion, neither of which opens a here-document. Quotes inside
/// are honoured, so a `}` in a quoted default cannot end it early.
pub(super) fn skip_bracketed(t: &Chars<'_>, j: usize) -> usize {
    let opener = t.at(j);
    let closer = if opener == Some('[') { ']' } else { '}' };
    let n = t.len();
    let mut depth = 0usize;
    let mut k = j;
    while k < n {
        if t.is(k, '\\') {
            k += 2;
            continue;
        }
        if t.is(k, '\'') {
            k = find(t, '\'', k + 1).map_or(n, |close| close + 1);
            continue;
        }
        if t.is(k, '"') {
            k += 1;
            while k < n && !t.is(k, '"') {
                k += if t.is(k, '\\') { 2 } else { 1 };
            }
            k += 1;
            continue;
        }
        if t.at(k) == opener {
            depth += 1;
        } else if t.is(k, closer) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return k + 1;
            }
        }
        k += 1;
    }
    j + 1
}

/// True when `line` closes a body delimited by `tag`.
///
/// Looser than the shell on purpose: stripping both ends and accepting a `)`
/// or backtick after the tag can only end a body EARLIER than the shell would
/// (bash itself ends one at `EOF)` inside `$( … )`), and an early end shows
/// more text to the checks, never less.
pub(super) fn ends_body(line: &str, tag: &str) -> bool {
    let s = py_strip(line);
    s == tag
        || s.strip_prefix(tag)
            .is_some_and(|rest| rest.starts_with([')', '`']))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "heredoc_word_tests.rs"]
mod tests;
