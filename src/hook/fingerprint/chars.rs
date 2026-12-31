//! The character questions `fingerprint.py`'s patterns ask, answered the way
//! Python's `re` answers them on a `str`.

use crate::hook::shell::text::py_space;

/// Python's `\w` on a `str`: `isalnum()` or `_`.
///
/// debt: `char::is_alphanumeric` also counts Unicode's `Other_Alphabetic`
///       (some combining marks and circled letters), which Python's `\w` does
///       not, so a `\b` beside one of those reads as no boundary here and a
///       vendor match is missed; a placeholder word's `\w*` tail over one is
///       cleared here and reported in Python. The `regex` crate is built
///       without its general-category tables, and `env_dump::expression`
///       carries the same ceiling.
///       Upgrade trigger: a corpus case with such a character beside a
///       vendor prefix or inside a placeholder word.
pub fn is_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// `[^\S\n]`: whitespace on one line.
pub fn is_hspace(c: char) -> bool {
    c != '\n' && py_space(c)
}

/// The character ending at byte `at`, if any.
pub fn before(s: &str, at: usize) -> Option<char> {
    s.get(..at).and_then(|head| head.chars().next_back())
}

/// The character starting at byte `at`, if any.
pub fn after(s: &str, at: usize) -> Option<char> {
    s.get(at..).and_then(|tail| tail.chars().next())
}

/// `\b` at byte `at`.
pub fn boundary(s: &str, at: usize) -> bool {
    before(s, at).is_some_and(is_word) != after(s, at).is_some_and(is_word)
}

/// Python's `re.IGNORECASE` on a `str`, for one character of a pattern that is
/// an ASCII letter: its two cases, and the four characters outside ASCII that
/// Python folds onto one (`İ` and `ı` onto `i`, `ſ` onto `s`, the Kelvin sign
/// onto `k`). Measured over every code point; `ci_matches_python` holds it.
pub fn ci_eq(c: char, letter: char) -> bool {
    let lower = letter.to_ascii_lowercase();
    if c.to_ascii_lowercase() == lower && c.is_ascii() {
        return true;
    }
    matches!(
        (lower, c),
        ('i', '\u{130}' | '\u{131}') | ('s', '\u{17F}') | ('k', '\u{212A}')
    )
}

/// The characters outside ASCII an ASCII-letter class gains under
/// `re.IGNORECASE`, spelled for a `regex` class.
pub const CI_EXTRA: &str = r"\x{130}\x{131}\x{17F}\x{212A}";

/// An ASCII word as a case-insensitive `regex` fragment, by [`ci_eq`]'s rule.
pub fn ci_pattern(word: &str) -> String {
    let mut out = String::new();
    for c in word.chars() {
        if c.is_ascii_alphabetic() {
            let lower = c.to_ascii_lowercase();
            out.push('[');
            out.push(lower);
            out.push(c.to_ascii_uppercase());
            match lower {
                'i' => out.push_str(r"\x{130}\x{131}"),
                's' => out.push_str(r"\x{17F}"),
                'k' => out.push_str(r"\x{212A}"),
                _ => {}
            }
            out.push(']');
        } else {
            out.push_str(&regex::escape(&c.to_string()));
        }
    }
    out
}

/// True when `s` starts with `word` under [`ci_eq`]; the byte length of the
/// matched prefix of `s`.
pub fn ci_prefix(s: &str, word: &str) -> Option<usize> {
    let mut used = 0;
    let mut chars = s.chars();
    for w in word.chars() {
        let c = chars.next()?;
        let same = if w.is_ascii_alphabetic() {
            ci_eq(c, w)
        } else {
            c == w
        };
        if !same {
            return None;
        }
        used += c.len_utf8();
    }
    Some(used)
}

/// The number of characters in `s`: Python's `len`.
pub fn len(s: &str) -> usize {
    s.chars().count()
}
