//! A script's shell comments, blanked so the scan reads only what runs.
//!
//! A comment that quotes an act — ``# never `<runner> -- env` here`` — is prose
//! about the act, and without the blanking its backticks read as a command
//! substitution and its `;` starts a statement. Strings need no such step: the
//! statement scan already reads a quoted word as an argument.

use crate::hook::shell::heredocs;
use crate::hook::shell::text::Chars;

/// `scripts.blank_comments`: `text` with every shell comment blanked, byte
/// length preserved.
///
/// A `#` starts a comment only at the start of a word, outside quotes, and
/// outside a here-document body: `$#`, `${#A}` and `a#b` are not comments, and
/// a heredoc body is data whose own scanners decide what it is.
pub fn blank_comments(text: &str) -> String {
    if text.is_empty() || !text.contains('#') {
        return text.to_owned();
    }
    let t = Chars::new(text);
    let n = t.len();
    let mut skip = vec![false; n];
    for doc in heredocs(text) {
        for &(a, b) in &doc.spans {
            for k in t.index(a)..t.index(b) {
                if let Some(s) = skip.get_mut(k) {
                    *s = true;
                }
            }
        }
    }
    let mut blank = vec![false; n];
    let mut i = 0;
    // The quote being read: none, `'`, `"`, or ANSI-C `$'`, where a backslash
    // DOES escape.
    let mut quote: Option<(char, bool)> = None;
    while i < n {
        if skip.get(i).copied().unwrap_or(false) {
            i += 1;
            continue;
        }
        let Some(c) = t.at(i) else { break };
        let single = matches!(quote, Some(('\'', false)));
        if c == '\\' && !single {
            i += 2;
            continue;
        }
        if let Some((close, _)) = quote {
            if c == close {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '$' && t.is(i + 1, '\'') {
            quote = Some(('\'', true));
            i += 2;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some((c, false));
            i += 1;
            continue;
        }
        let at_word_start = i == 0 || t.is_space(i - 1) || t.is_in(i - 1, ";&|()");
        if c == '#' && at_word_start {
            let end = (i..n).find(|&k| t.is(k, '\n')).unwrap_or(n);
            for k in i..end {
                if let Some(b) = blank.get_mut(k) {
                    *b = true;
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    t.render(&blank)
}
