//! The seven lookarounds and the one backreference of the Python grammar,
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
//! | `(?<!<)`, `(?!<)`, `\1` | `heredoc_lex.HEREDOC_OPEN` | [`heredoc_open_at`] |

use regex::Captures;

use super::patterns::{
    KEYWORD_BAIL, KEYWORD_CUT, UNESCAPED_DQUOTE, VAR_REF, holds_any, re, var_name,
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

/// One match of Python's `HEREDOC_OPEN`: its byte span, the quote around its
/// delimiter if any, and the delimiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeredocOpen<'a> {
    pub start: usize,
    pub end: usize,
    pub quote: Option<char>,
    pub tag: &'a str,
}

/// Python's `HEREDOC_OPEN.match(text, at)`, at byte `at`.
///
/// The pattern is `(?<!<)<<(?!<)-?[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1`:
/// two lookarounds that keep a here-STRING's `<<<` out, and a backreference
/// that closes the delimiter with the quote it opened with. Each becomes a test
/// by hand, and no backtracking could find a second way to match: `-?` and
/// `[ \t]*` given back leave a `-`, a space or a tab where a quote or a tag
/// must start; and with the quote group empty the tag would have to start at
/// the quote. The tag is greedy over its own class, so a shorter tag is
/// followed by a tag character, never the closing quote. Every character the
/// pattern names is ASCII, so it walks bytes.
pub fn heredoc_open_at(text: &str, at: usize) -> Option<HeredocOpen<'_>> {
    let b = text.as_bytes();
    let byte = |k: usize| b.get(k).copied();
    // The `(?!<)` test never decides a match alone: a `<` after `<<` starts
    // neither the quote nor the tag, so the walk below refuses it anyway. It is
    // kept as the pattern spells it, and no input can tell the two apart.
    if byte(at) != Some(b'<') || byte(at + 1) != Some(b'<') || byte(at + 2) == Some(b'<') {
        return None;
    }
    if at > 0 && byte(at - 1) == Some(b'<') {
        return None;
    }
    let mut j = at + 2;
    if byte(j) == Some(b'-') {
        j += 1;
    }
    while matches!(byte(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    let quote = match byte(j) {
        Some(q @ (b'\'' | b'"')) => {
            j += 1;
            Some(char::from(q))
        }
        _ => None,
    };
    if !byte(j).is_some_and(|c| c.is_ascii_alphabetic() || c == b'_') {
        return None;
    }
    let tag_start = j;
    while byte(j).is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
        j += 1;
    }
    let tag = text.get(tag_start..j)?;
    if let Some(q) = quote {
        if byte(j) != Some(q as u8) {
            return None;
        }
        j += 1;
    }
    Some(HeredocOpen {
        start: at,
        end: j,
        quote,
        tag,
    })
}

/// Python's `HEREDOC_OPEN.finditer(text)`: every opener, left to right, each
/// search resuming where the last match ended. A match starts at `<<`, so only
/// those starts are tried.
pub fn heredoc_opens(text: &str) -> Vec<HeredocOpen<'_>> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = text.get(from..).and_then(|rest| rest.find("<<")) {
        let at = from + found;
        match heredoc_open_at(text, at) {
            Some(m) => {
                from = m.end;
                out.push(m);
            }
            None => from = at + 1,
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
