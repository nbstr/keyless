//! A word in `$'…'` or `$"…"`, as the program it is handed receives it.
//!
//! `bash -c $'op read x'` runs what `bash -c 'op read x'` runs, and `$'a\nb'`
//! holds the newline that makes two commands of it. A reader that knows only
//! the plain quotes takes the word for text that no shell opens. The Python
//! pack's `dollar_quotes`.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::patterns::Pattern;
use super::text::sub;

/// One backslash escape of ANSI-C quoting: `\xHH`, `\uHHHH`, `\UHHHHHHHH`,
/// `\NNN` in octal, `\cX`, or a backslash before any one character.
static ESCAPE: Pattern = LazyLock::new(|| {
    Regex::new(
        r"(?s)\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.)|(.))",
    )
    .ok()
});

/// What one escape decodes to.
fn decoded(c: &Captures<'_>) -> String {
    let whole = c.get(0).map_or("", |m| m.as_str());
    for k in 1..=3 {
        if let Some(digits) = c.get(k).filter(|m| !m.as_str().is_empty()) {
            return u32::from_str_radix(digits.as_str(), 16)
                .ok()
                // Past Unicode the escape stays as written. `char::from_u32`
                // refuses those codes too; the bound is Python's, kept in view.
                .filter(|&code| code < 0x11_0000)
                .and_then(char::from_u32)
                .map_or_else(|| whole.to_owned(), String::from);
        }
    }
    if let Some(octal) = c.get(4).filter(|m| !m.as_str().is_empty()) {
        let code = u32::from_str_radix(octal.as_str(), 8).unwrap_or(0) & 0xFF;
        return char::from_u32(code).map_or_else(|| whole.to_owned(), String::from);
    }
    if let Some(ch) = c.get(5).and_then(|m| m.as_str().chars().next()) {
        return char::from_u32(u32::from(ch) & 0x1F).map_or_else(|| whole.to_owned(), String::from);
    }
    let Some(ch) = c.get(6).and_then(|m| m.as_str().chars().next()) else {
        return whole.to_owned();
    };
    match ch {
        'n' => "\n".to_owned(),
        't' => "\t".to_owned(),
        'r' => "\r".to_owned(),
        'a' => "\u{7}".to_owned(),
        'b' => "\u{8}".to_owned(),
        'e' | 'E' => "\u{1b}".to_owned(),
        'f' => "\u{c}".to_owned(),
        'v' => "\u{b}".to_owned(),
        '\\' | '\'' | '"' | '?' => ch.to_string(),
        _ => whole.to_owned(),
    }
}

/// The text of a word that is ONE quoted string, or `None` when it is not one.
/// A plain quote keeps its inside as written; `$'…'` has its escapes decoded.
pub fn quoted_text(word: &str) -> Option<String> {
    let b = word.as_bytes();
    let (first, last) = (b.first().copied(), b.last().copied());
    if b.len() >= 2 && first == last && matches!(first, Some(b'\'' | b'"')) {
        return Some(sub(word, 1, word.len() - 1).to_owned());
    }
    if b.len() >= 3 && first == Some(b'$') && b.get(1).copied() == last {
        let inner = sub(word, 2, word.len() - 1);
        match last {
            Some(b'\'') => {
                if !inner.contains('\\') {
                    return Some(inner.to_owned());
                }
                return Some(match ESCAPE.as_ref() {
                    Some(r) => r.replace_all(inner, decoded).into_owned(),
                    None => inner.to_owned(),
                });
            }
            Some(b'"') => return Some(inner.to_owned()),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "dollar_quotes_tests.rs"]
mod tests;
