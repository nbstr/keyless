//! Quotes: blanking what they cover, and splitting words around them.

use super::text::{Chars, sub};

/// Blank quoted interiors AND backslash escapes, preserving byte length.
///
/// Single quotes are literal in every shell. Double quotes still interpolate,
/// but for ACT detection the distinction does not matter: text inside either is
/// an argument, not a command position.
///
/// A backslash escape is the same statement in one character. `\;`, `\(`, `\|`
/// and `\&` are LITERALS the shell hands the program as argument characters,
/// which is the whole reason they are written with a backslash. Leaving the
/// escaped character standing in a view whose only job is to say where a
/// COMMAND begins cut `find ~ \( -name ".netrc" -o … \)` at its own
/// parentheses, so `.netrc` was read as a head and a filesystem sweep was
/// refused as a credential read.
///
/// Blanking BOTH characters is what keeps this from becoming a hole: `\\;` is
/// an escaped backslash followed by a REAL separator; the pair is consumed as a
/// unit, the `;` after it is never reached by the escape branch, and it still
/// cuts.
pub fn strip_quoted(cmd: &str) -> String {
    let t = Chars::new(cmd);
    let n = t.len();
    let mut blank = vec![false; n];
    let mut mark = |k: usize| {
        if let Some(b) = blank.get_mut(k) {
            *b = true;
        }
    };
    let mut i = 0;
    while i < n {
        if t.is(i, '\\') {
            mark(i);
            mark(i + 1);
            i += 2;
            continue;
        }
        if t.is(i, '$') && t.is(i + 1, '\'') {
            // ANSI-C quoting, where a backslash DOES escape: `$'\''` is one
            // quote character and the string is closed. Read as '…', the `'`
            // after the backslash closed it early, the next `'` opened a string
            // the shell never sees, and `echo $'\''; <verb>; echo ''` hid its
            // verb from every act-detecting view.
            let mut j = i + 2;
            while j < n && !t.is(j, '\'') {
                mark(j);
                if t.is(j, '\\') && j + 1 < n {
                    mark(j + 1);
                    j += 1;
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        if t.is(i, '\'') || t.is(i, '"') {
            let double = t.is(i, '"');
            let mut j = i + 1;
            while j < n {
                if t.is(j, '\\') && double {
                    mark(j);
                    mark(j + 1);
                    j += 2;
                    continue;
                }
                if t.is(j, if double { '"' } else { '\'' }) {
                    break;
                }
                mark(j);
                j += 1;
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    t.render(&blank)
}

/// Byte spans of shell words, quotes grouping rather than splitting.
///
/// A quoted span is one word even when it holds spaces, which is what makes
/// `-c "cat .env"` two words and not three. A backslash-newline is deleted by
/// the shell before it tokenizes anything, so it neither starts nor ends a word.
pub fn words(text: &str) -> Vec<(usize, usize)> {
    let t = Chars::new(text);
    let n = t.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if t.is_space(i) {
            i += 1;
            continue;
        }
        if t.is(i, '\\') && t.is(i + 1, '\n') {
            i += 2;
            continue;
        }
        let start = i;
        while i < n && !t.is_space(i) {
            if t.is(i, '\\') {
                i += 2;
                continue;
            }
            if t.is(i, '$') && t.is(i + 1, '\'') {
                // ANSI-C quoting: a backslash escapes, see `strip_quoted`.
                i += 2;
                while i < n && !t.is(i, '\'') {
                    i += if t.is(i, '\\') { 2 } else { 1 };
                }
                i += 1;
                continue;
            }
            if t.is(i, '\'') || t.is(i, '"') {
                let double = t.is(i, '"');
                i += 1;
                while i < n {
                    if t.is(i, '\\') && double {
                        i += 2;
                        continue;
                    }
                    if t.is(i, if double { '"' } else { '\'' }) {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
        }
        out.push((t.byte(start), t.byte(i.min(n))));
    }
    out
}

/// The shell words of `text`, each with its enclosing quotes removed.
pub fn tokens(text: &str) -> Vec<&str> {
    words(text)
        .into_iter()
        .map(|(a, b)| unquote(sub(text, a, b)))
        .collect()
}

/// The words of `text`, raw: quotes kept.
pub fn raw_words(text: &str) -> Vec<&str> {
    words(text)
        .into_iter()
        .map(|(a, b)| sub(text, a, b))
        .collect()
}

/// True when `tok` is wholly quoted: at least two characters, opened and closed
/// by the same quote. `'a'b'c'` is, by this test; what it delivers is another
/// question, which `pattern_token::received` answers.
pub fn is_wholly_quoted(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    matches!(
        (bytes.first(), bytes.last()),
        (Some(&a), Some(&b)) if bytes.len() >= 2 && a == b && (a == b'\'' || a == b'"')
    )
}

/// A word with one pair of enclosing quotes removed, when it has one.
pub fn unquote(tok: &str) -> &str {
    if is_wholly_quoted(tok) {
        sub(tok, 1, tok.len() - 1)
    } else {
        tok
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "quoting_tests.rs"]
mod tests;
