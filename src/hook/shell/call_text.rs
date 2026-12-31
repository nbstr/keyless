//! The text of one string literal in a program, and the extent of one
//! bracketed span: the two pieces of [`super::call_arguments`] that read
//! characters rather than arguments.

use super::argv_exec::is_word;
use super::program_source::Language;
use super::text::py_space;

/// The value of a string literal, given its raw characters: quoting removed and
/// escapes decoded. A Perl `q{…}` or Ruby `%w(…)` drops its opener and its last
/// character; a Python triple-quoted string drops three quotes each side.
pub(super) fn string_value(raw: &[char], language: Language) -> String {
    let n = raw.len();
    if let Some(open) = quote_word_end(raw) {
        return raw
            .iter()
            .take(n.saturating_sub(1))
            .skip(open + 1)
            .collect();
    }
    let triple = |q: char| raw.iter().take(3).filter(|&&c| c == q).count() == 3;
    let size = if language == Language::Python && (triple('"') || triple('\'')) {
        3
    } else {
        1
    };
    let opener: Vec<char> = raw.iter().take(size).copied().collect();
    let closed = n >= 2 * size && raw.ends_with(&opener);
    let body = if closed {
        raw.get(size..n - size).unwrap_or(&[])
    } else {
        raw.get(size..).unwrap_or(&[])
    };
    unescape(body)
}

/// `_QUOTE_WORD.match(raw).end()`, Python's `(?:q[qw]?\s*|%[wWqQ])(?=[^\w\s])`:
/// the index of the opening bracket of a Perl `q…` or Ruby `%w…` string. The
/// optional letter and the spaces are taken greedily: giving one back leaves a
/// word character or a space where the lookahead needs neither.
pub(super) fn quote_word_end(raw: &[char]) -> Option<usize> {
    let at = |k: usize| raw.get(k).copied();
    let k = match at(0)? {
        'q' => {
            let mut k = if matches!(at(1), Some('q' | 'w')) {
                2
            } else {
                1
            };
            while at(k).is_some_and(py_space) {
                k += 1;
            }
            k
        }
        '%' if matches!(at(1), Some('w' | 'W' | 'q' | 'Q')) => 2,
        _ => return None,
    };
    at(k)
        .is_some_and(|c| !is_word(c) && !py_space(c))
        .then_some(k)
}

/// `_ESCAPE.sub(...)`: `\n` and `\t` decoded, a backslash-newline dropped, and
/// any other escaped character kept without its backslash.
pub(super) fn unescape(body: &[char]) -> String {
    let mut out = String::new();
    let mut k = 0;
    while let Some(&c) = body.get(k) {
        match (c, body.get(k + 1)) {
            ('\\', Some(&e)) => {
                match e {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    '\n' => {}
                    other => out.push(other),
                }
                k += 2;
            }
            _ => {
                out.push(c);
                k += 1;
            }
        }
    }
    out
}

/// The index past the bracket closing the one at `i`, at most `most` on.
pub(super) fn matching(view: &[char], i: usize, most: isize) -> usize {
    let opener = view.get(i).copied().unwrap_or('(');
    let closer = match opener {
        '[' => ']',
        '{' => '}',
        _ => ')',
    };
    let stop = view
        .len()
        .min(i.saturating_add(usize::try_from(most).unwrap_or(0)));
    let mut depth = 0i64;
    for k in i..stop {
        match view.get(k) {
            Some(&c) if c == opener => depth += 1,
            Some(&c) if c == closer => {
                depth -= 1;
                if depth == 0 {
                    return k + 1;
                }
            }
            _ => {}
        }
    }
    stop
}

/// True when the character at `i` of `view` ends a call written without
/// parentheses: `;`, a newline, `||`, `&&`, or one of the language's own words
/// between two spaces (Python's `\s(?:or|and|…)\s`).
pub(super) fn ends_call(language: Language, view: &[char], i: usize) -> bool {
    let at = |k: usize| view.get(k).copied();
    let Some(c) = at(i) else {
        return false;
    };
    if c == ';' || c == '\n' {
        return true;
    }
    if (c == '|' && at(i + 1) == Some('|')) || (c == '&' && at(i + 1) == Some('&')) {
        return true;
    }
    let words: &[&str] = match language {
        Language::Perl => &["or", "and", "if", "unless"],
        Language::Ruby => &["or", "and", "if", "unless", "do"],
        Language::Opaque => &["with", "without", "as", "user", "password", "giving"],
        Language::Python | Language::Js | Language::Php => return false,
    };
    py_space(c)
        && words.iter().any(|w| {
            let n = w.chars().count();
            w.chars()
                .enumerate()
                .all(|(k, wc)| at(i + 1 + k) == Some(wc))
                && at(i + 1 + n).is_some_and(py_space)
        })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "call_text_tests.rs"]
mod tests;
