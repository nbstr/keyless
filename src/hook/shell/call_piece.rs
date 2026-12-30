//! One argument of a call while it is read: its literals, and a `_` for each
//! run of anything else. [`super::call_arguments`] feeds it one character or one
//! string at a time.

use super::argv_exec::is_word;
use super::patterns::re;
use super::process_patterns::NAME;
use super::program_source::Language;
use super::text::{py_space, py_strip};

/// An argument: its literal text, or "" with the identifier it is exactly one
/// of, when it holds no literal.
pub(super) type Part = (String, Option<String>);

/// The options that ARE the command: `args=[…]`, `Deno.Command(p, {args: […]})`.
pub(super) const ARGV_OPTIONS: &[&str] = &["args", "cmd"];

#[derive(Default)]
pub(super) struct Piece {
    text: Vec<String>,
    pub other: String,
    literals: bool,
    option: bool,
}

impl Piece {
    fn clear(&mut self) {
        *self = Piece::default();
    }

    /// True when this argument is a named option other than the argv.
    pub(super) fn is_option(&mut self) -> bool {
        if !self.option && self.text.is_empty() {
            self.option =
                option_match(&self.other).is_some_and(|(name, _)| !ARGV_OPTIONS.contains(&name));
        }
        self.option
    }

    pub(super) fn literal(&mut self, value: String, language: Language) {
        self.is_option();
        let mut before = std::mem::take(&mut self.other);
        if language == Language::Python {
            before = strip_string_prefix(&before).to_owned();
        }
        let named = option_match(&before).filter(|_| self.text.is_empty());
        let unknown = match named {
            Some((_, end)) => before.get(end..).unwrap_or(""),
            None => &before,
        };
        self.unknown(unknown);
        self.text.push(value);
        self.literals = true;
    }

    fn unknown(&mut self, raw: &str) {
        if raw.chars().any(is_word) {
            self.text.push("_".to_owned());
        }
    }

    /// Close this argument. Before a bracket, a callee or a joiner (`x.f(`,
    /// `" ".join(`) is no word of the command and is dropped.
    pub(super) fn end(&mut self, out: &mut Vec<Part>, before_bracket: bool) {
        let raw = self.other.clone();
        let option = self.is_option();
        if before_bracket && py_strip(&self.text.concat()).is_empty() {
            self.clear();
            return;
        }
        self.unknown(&raw);
        let text = if self.literals {
            self.text.concat()
        } else {
            String::new()
        };
        if !option && !py_strip(&text).is_empty() {
            out.push((text, None));
        } else if !option && !py_strip(&raw).is_empty() {
            let name = if self.literals { None } else { name_of(&raw) };
            out.push((String::new(), name));
        }
        self.clear();
    }
}

/// `_OPTION.match(s)`, Python's `\s*(\w+)\s*(?:=(?![=>~])|:(?!:))\s*`: the
/// option's name and the byte offset past the match. `\w+` and each `\s*` are
/// followed by a character they cannot hold, so there is one way to match and
/// the lookaheads are a test of the character after the `=` or `:`.
pub(super) fn option_match(s: &str) -> Option<(&str, usize)> {
    let skip = |at: usize| {
        at + s
            .get(at..)
            .map_or(0, |r| r.len() - r.trim_start_matches(py_space).len())
    };
    let start = skip(0);
    let rest = s.get(start..)?;
    let len = rest.len() - rest.trim_start_matches(is_word).len();
    if len == 0 {
        return None;
    }
    let name = rest.get(..len)?;
    let at = skip(start + len);
    let mut after = s.get(at..)?.chars();
    let sign = after.next()?;
    let next = after.next();
    let ok = match sign {
        '=' => !next.is_some_and(|c| "=>~".contains(c)),
        ':' => next != Some(':'),
        _ => false,
    };
    ok.then(|| (name, skip(at + 1)))
}

/// `_STRING_PREFIX.sub("", s)`, Python's `(?<!\w)[rbfuRBFU]{1,2}\Z`: the one or
/// two prefix letters ending `s` dropped, when no word character precedes
/// them. Two are tried before one, as the search tries the earlier start; one
/// cannot match after two fail, because then a prefix letter, a word character,
/// precedes it.
fn strip_string_prefix(s: &str) -> &str {
    let prefix = |c: Option<char>| c.is_some_and(|c| "rbfuRBFU".contains(c));
    let mut back = s.chars().rev();
    let (last, second, third) = (back.next(), back.next(), back.next());
    let cut = if prefix(last) && prefix(second) && !third.is_some_and(is_word) {
        2
    } else if prefix(last) && !second.is_some_and(is_word) {
        1
    } else {
        0
    };
    // Each prefix letter is one byte.
    s.get(..s.len() - cut).unwrap_or(s)
}

/// `_NAME.match(raw).group(1)`: the identifier an argument is exactly one of.
fn name_of(raw: &str) -> Option<String> {
    re(&NAME)?
        .captures(raw)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "call_piece_tests.rs"]
mod tests;
