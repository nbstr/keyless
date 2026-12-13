//! The five lookarounds and the one backreference of the Python grammar,
//! rewritten for the `regex` crate, which has neither: every match there is
//! linear in its input.
//!
//! Each rewrite is a match plus an explicit test, and its comment says why the
//! two agree. `tests/hook_grammar.rs` runs each one against Python's own `re`
//! on every input the corpora give it and on strings drawn from the pattern's
//! own alphabet (`tests/hook_grammar/lookarounds.jsonl`).
//!
//! | Python | Where | Rewrite |
//! | --- | --- | --- |
//! | `(?=[\s\n])` | `shellview._separator_positions` | [`keyword_cuts`] |
//! | `(?=[\s;&\|]\|$)` | `bindings._KEYWORD` | [`has_bail_keyword`] |
//! | `(?<![…])NAME(?![…])` | `bindings._only_reads_elsewhere` | [`name_occurrences`] |
//! | `(?![A-Za-z0-9_])` | `bindings.resolve` | [`replace_var_refs`] |
//! | `(?<!\\)"` | `pattern_token._received` | [`has_unescaped_dquote`] |
//! | `\1` | `shellview._HEREDOC_OPEN` | [`heredoc_opens`] |

use regex::Captures;

use super::patterns::{
    HEREDOC_OPEN, KEYWORD_BAIL, KEYWORD_CUT, UNESCAPED_DQUOTE, VAR_REF, holds_any, re, var_name,
};
use super::text::py_space;

/// Where a command begins after a shell keyword, as byte offsets: the ends of
/// the keywords Python's
/// `(?:^|[\s;&|(){}\n])(do|then|else|elif|while|until|if)(?=[\s\n])` finds.
///
/// The lookahead cannot be consumed, because `finditer` resumes at the end of
/// the keyword and the whitespace after it is the next match's own prefix:
/// `if then` cuts after both. So each candidate is tested by hand, and a
/// candidate that fails is retried one character on, as `finditer` retries.
/// That is exact because no start has a second way to match: the anchor and
/// the separator class cannot both precede a keyword at the same start (a
/// keyword begins with a letter), and no keyword is a prefix of another.
pub fn keyword_cuts(view: &str) -> Vec<usize> {
    if !holds_any(
        view,
        &["do", "then", "else", "elif", "while", "until", "if"],
    ) {
        return Vec::new();
    }
    let Some(r) = re(&KEYWORD_CUT) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(c) = r.captures_at(view, pos) {
        let (Some(all), Some(word)) = (c.get(0), c.get(1)) else {
            break;
        };
        let next = view.get(word.end()..).and_then(|rest| rest.chars().next());
        if next.is_some_and(py_space) {
            out.push(word.end());
            pos = word.end();
        } else {
            pos = all.start() + char_len_at(view, all.start());
        }
    }
    out
}

/// True when `view` holds a keyword that can rebind or scope a name.
///
/// Python's `(?:^|[\s;&|])(?:for|…|esac)(?=[\s;&|]|$)` is only ever SEARCHED,
/// and whether a match exists does not depend on whether its last character is
/// consumed, so the lookahead becomes a consumed class. Its `$` needs no `\n?`:
/// a newline is already in the class.
pub fn has_bail_keyword(view: &str) -> bool {
    const KEYWORDS: [&str; 11] = [
        "for", "select", "case", "while", "until", "if", "function", "do", "done", "fi", "esac",
    ];
    if !holds_any(view, &KEYWORDS) {
        return false;
    }
    re(&KEYWORD_BAIL).is_some_and(|r| r.is_match(view))
}

/// Byte offsets of every occurrence of `name` standing alone: not preceded and
/// not followed by a name character.
///
/// Python's `(?<![A-Za-z0-9_])NAME(?![A-Za-z0-9_])` with `finditer`. The
/// rewrite tests every occurrence, overlapping ones included, against both
/// boundaries by hand. It is exact because two occurrences that both pass can
/// never overlap (the later would start after a name character inside the
/// earlier), so `finditer`'s non-overlapping scan cannot skip one that passes.
pub fn name_occurrences(text: &str, name: &str) -> Vec<usize> {
    let mut out = Vec::new();
    if name.is_empty() {
        return out;
    }
    let bytes = text.as_bytes();
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(found) = text.get(from..).and_then(|rest| rest.find(name)) {
        let at = from + found;
        let before = at.checked_sub(1).and_then(|k| bytes.get(k)).copied();
        let after = bytes.get(at + name.len()).copied();
        if !before.is_some_and(is_name_byte) && !after.is_some_and(is_name_byte) {
            out.push(at);
        }
        from = at + char_len_at(text, at);
    }
    out
}

/// `text` with every `$NAME` / `${NAME}` that `value` answers replaced.
///
/// Python's pattern ends its bare form in `(?![A-Za-z0-9_])`, and that
/// lookahead never fails: the name before it is greedy over exactly those
/// characters, so whatever follows the longest name is not one of them. The
/// rewrite drops it.
pub fn replace_var_refs(text: &str, value: impl Fn(&str) -> Option<String>) -> String {
    if !text.contains('$') {
        return text.to_owned();
    }
    match re(&VAR_REF) {
        Some(r) => r
            .replace_all(text, |c: &Captures<'_>| {
                let whole = c.get(0).map_or("", |m| m.as_str());
                var_name(c)
                    .and_then(&value)
                    .unwrap_or_else(|| whole.to_owned())
            })
            .into_owned(),
        None => text.to_owned(),
    }
}

/// The span and name of every match [`replace_var_refs`] makes, for the
/// equivalence test against Python's pattern.
pub fn var_ref_spans(text: &str) -> Vec<(usize, usize, String)> {
    match re(&VAR_REF) {
        Some(r) => r
            .captures_iter(text)
            .filter_map(|c| {
                let m = c.get(0)?;
                Some((m.start(), m.end(), var_name(&c)?.to_owned()))
            })
            .collect(),
        None => Vec::new(),
    }
}

/// True when `inner` holds a `"` with no backslash immediately before it.
///
/// Python's `(?<!\\)"`, searched. A `"` at the start has nothing before it and
/// any other has one character before it, so the lookbehind is the alternation
/// of the start and a consumed character that is not a backslash.
pub fn has_unescaped_dquote(inner: &str) -> bool {
    if !inner.contains('"') {
        return false;
    }
    re(&UNESCAPED_DQUOTE).is_some_and(|r| r.is_match(inner))
}

/// Every here-document opener on one line: `(tag, quoted)`.
///
/// Python's `<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1` ends in a backreference:
/// the delimiter closes with the quote it opened with. The rewrite matches
/// without `\1` and then requires the closing quote by hand. It is exact
/// because no backtracking can rescue a start whose quote does not close: the
/// tag is greedy over its own class, so a shorter tag is followed by a tag
/// character rather than a quote; and with no opening quote the tag would have
/// to begin at the quote, which is not in its class. So such a start has no
/// match at all, and the scan moves one character on, as `finditer` does.
pub fn heredoc_opens(line: &str) -> Vec<(String, bool)> {
    if !line.contains("<<") {
        return Vec::new();
    }
    let Some(r) = re(&HEREDOC_OPEN) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(c) = r.captures_at(line, pos) {
        let (Some(all), Some(quote), Some(tag)) = (c.get(0), c.get(1), c.get(2)) else {
            break;
        };
        let q = quote.as_str();
        if q.is_empty() {
            out.push((tag.as_str().to_owned(), false));
            pos = all.end();
        } else if line
            .get(tag.end()..)
            .is_some_and(|rest| rest.starts_with(q))
        {
            out.push((tag.as_str().to_owned(), true));
            pos = tag.end() + q.len();
        } else {
            pos = all.start() + char_len_at(line, all.start());
        }
    }
    out
}

/// The byte length of the character at byte offset `at`, 1 past the end.
fn char_len_at(s: &str, at: usize) -> usize {
    s.get(at..)
        .and_then(|rest| rest.chars().next())
        .map_or(1, char::len_utf8)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "lookarounds_tests.rs"]
mod tests;
