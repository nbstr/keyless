//! A credential-named key assigned an opaque value: `fingerprint.py`'s
//! `_ASSIGN`, walked by hand.
//!
//! ```text
//! (?i)(?<![A-Za-z0-9])(?P<kw>token|secret_key|…|auth-token)
//!     ["']?[^\S\n]*[:=][^\S\n]*
//!     (?:"([^"\n]{12,256})"|'([^'\n]{12,256})'|([A-Za-z0-9+/_.=~-]{12,256}))
//! ```
//!
//! `regex` has no lookbehind, and the quoted alternatives are counted runs of
//! negated Unicode classes, which it would build into a large automaton on
//! every fresh process. Neither is needed: after the keyword every piece is
//! decided by the next character, because each class stops where the next
//! piece must start, so Python's backtracking can give nothing back that
//! leads to another match. Only the keyword itself has rivals at one offset
//! (`secret_key` before `secret`, `credentials` before `credential`), and
//! they are tried in the alternation's order.

use std::sync::LazyLock;

use regex::Regex;

use super::chars::{after, before, ci_pattern, ci_prefix, is_hspace};
use crate::hook::shell::text::from;

/// The keyword alternatives, in Python's order, `credentials?` as its two
/// readings, greedy first.
const KEYWORDS: &[&str] = &[
    "token",
    "secret_key",
    "secret-key",
    "secret",
    "pgpassword",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "access-key",
    "private_key",
    "private-key",
    "signing_key",
    "signing-key",
    "encryption_key",
    "encryption-key",
    "credentials",
    "credential",
    "auth_token",
    "auth-token",
];

/// One match: the keyword's span, the value's span (the quotes outside it),
/// and where the match ends, where `finditer` resumes.
pub struct Hit {
    pub keyword: (usize, usize),
    pub value: (usize, usize),
    pub end: usize,
}

/// `[A-Za-z0-9]` under `re.IGNORECASE`: the lookbehind's class.
fn alnum_ci(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '\u{130}' | '\u{131}' | '\u{17F}' | '\u{212A}')
}

/// `[A-Za-z0-9+/_.=~-]` under `re.IGNORECASE`.
fn bare_value(c: char) -> bool {
    alnum_ci(c) || "+/_.=~-".contains(c)
}

/// A run of `ok` characters from byte `at`: its end and its length in
/// characters, stopping one past `cap` so a run over the bound is seen.
fn run(text: &str, at: usize, ok: impl Fn(char) -> bool, cap: usize) -> (usize, usize) {
    let mut end = at;
    let mut n = 0;
    for c in from(text, at).chars() {
        if n > cap || !ok(c) {
            break;
        }
        n += 1;
        end += c.len_utf8();
    }
    (end, n)
}

/// The rest of the pattern after a keyword ending at byte `at`.
fn tail(text: &str, at: usize) -> Option<((usize, usize), usize)> {
    let b = text.as_bytes();
    let mut i = at;
    if matches!(b.get(i), Some(b'"' | b'\'')) {
        i += 1;
    }
    i = run(text, i, is_hspace, usize::MAX).0;
    if !matches!(b.get(i), Some(b':' | b'=')) {
        return None;
    }
    i = run(text, i + 1, is_hspace, usize::MAX).0;
    match b.get(i) {
        Some(&q @ (b'"' | b'\'')) => {
            let quote = char::from(q);
            let (end, n) = run(text, i + 1, |c| c != quote && c != '\n', 256);
            ((12..=256).contains(&n) && b.get(end) == Some(&q)).then_some(((i + 1, end), end + 1))
        }
        _ => {
            // Bounded, with nothing after it: the first 256 characters.
            let (mut end, n) = run(text, i, bare_value, 256);
            if n > 256 {
                end = from(text, i)
                    .char_indices()
                    .nth(256)
                    .map_or(end, |(k, _)| i + k);
            }
            (n >= 12).then_some(((i, end), end))
        }
    }
}

/// Where any keyword starts, by [`ci_pattern`]'s folding: the candidates the
/// walk below judges, found by the compiled engine rather than by testing
/// every character, which a 100 KB write would pay for in full.
static OPEN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let alternation: Vec<String> = KEYWORDS.iter().copied().map(ci_pattern).collect();
    Regex::new(&alternation.join("|")).ok()
});

/// `_ASSIGN.finditer(text)`.
pub fn find(text: &str) -> Vec<Hit> {
    let mut out = Vec::new();
    // Every match holds a `:` or a `=`.
    if !text.contains([':', '=']) {
        return out;
    }
    let Some(open) = OPEN.as_ref() else {
        return out;
    };
    let mut pos = 0;
    while let Some(found) = open.find_at(text, pos) {
        let at = found.start();
        let c = after(text, at).unwrap_or(' ');
        let hit = if before(text, at).is_some_and(alnum_ci) {
            None
        } else {
            KEYWORDS.iter().find_map(|kw| {
                let n = ci_prefix(from(text, at), kw)?;
                let (value, end) = tail(text, at + n)?;
                Some(Hit {
                    keyword: (at, at + n),
                    value,
                    end,
                })
            })
        };
        match hit {
            Some(hit) => {
                pos = hit.end;
                out.push(hit);
            }
            None => pos = at + c.len_utf8(),
        }
    }
    out
}
