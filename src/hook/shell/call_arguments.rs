//! The arguments of one call, read off a program in a language of its own.
//!
//! [`super::process_calls`] finds the calls that start a process and asks this
//! module what each is handed. Strings and comments are located once per
//! program, so a call is searched for on `view`, where both are blanked: a call
//! spelled inside either is text and is never found.
//!
//! An argument is a [`Part`], `(text, name)`. `text` is the literal, its parts
//! joined and everything that is not a literal in it written `_`: `"op read " +
//! ref` is `op read _`. It is "" for an argument holding no literal at all, and
//! `name` is then the identifier when the argument is exactly one. A list or a
//! nested call contributes its own elements in place, and an option (`env=…`,
//! `{stdio: …}`) contributes nothing.
//!
//! Offsets here are code-point indices, as Python's are: the budget below is
//! counted in characters, and `view` blanks each character with one space.

use std::collections::HashMap;

use super::call_piece::{Part, Piece};
use super::call_text::{ends_call, matching, string_value};
use super::patterns::re;
use super::process_patterns::{ARGV_LIST, assigned};
use super::program_source::Language;
use super::program_tokens::tokens;
use super::text::Chars;

/// Calls written side by side cost their own length to read, and calls nested
/// in each other cost the square of it. A program gets this much more than its
/// length; once that is spent, each call left is read for its first `LEAST`
/// characters.
///
/// debt: so a print verb is missed when it sits past `LEAST` characters into
///       the arguments of a call that follows hundreds of nested ones.
///       Upgrade trigger: a replayed session holds a program that spends it.
const BUDGET: isize = 1 << 17;
const LEAST: isize = 64;

/// debt: an argv list inside an option inside an argv list is read to this
///       depth only, where Python recurses until its own recursion limit
///       raises. Upgrade trigger: a program nests `{args: [...]}` this deep.
const MAX_DEPTH: usize = 512;

/// One program's text, with its strings and comments located once.
pub(super) struct Program<'a> {
    pub language: Language,
    pub code: &'a str,
    code_ch: Chars<'a>,
    /// The program with every string and comment blanked, one space per
    /// character.
    pub view: String,
    view_ch: Vec<char>,
    view_at: Vec<usize>,
    strings: HashMap<usize, usize>,
    comments: HashMap<usize, usize>,
    budget: isize,
    left: isize,
    names: HashMap<String, Vec<Part>>,
    assigned: Option<HashMap<String, Vec<usize>>>,
}

impl<'a> Program<'a> {
    pub(super) fn new(language: Language, code: &'a str) -> Self {
        let code_ch = Chars::new(code);
        let n = code_ch.len();
        let mut strings = HashMap::new();
        let mut comments = HashMap::new();
        let mut blank = vec![false; n];
        for (start, end, comment) in tokens(language, &code_ch) {
            if comment {
                comments.insert(start, end);
            } else {
                strings.insert(start, end);
            }
            for b in blank.iter_mut().take(end).skip(start) {
                *b = true;
            }
        }
        let view_ch: Vec<char> = (0..n)
            .map(|k| match code_ch.at(k) {
                Some(c) if !blank.get(k).copied().unwrap_or(false) => c,
                _ => ' ',
            })
            .collect();
        let view: String = view_ch.iter().collect();
        let view_at = view.char_indices().map(|(b, _)| b).collect();
        Program {
            language,
            code,
            code_ch,
            view,
            view_ch,
            view_at,
            strings,
            comments,
            budget: BUDGET + 2 * isize::try_from(n).unwrap_or(isize::MAX / 4),
            left: 0,
            names: HashMap::new(),
            assigned: None,
        }
    }

    /// The code-point index of byte `b` of `view`.
    pub(super) fn view_index(&self, b: usize) -> usize {
        self.view_at.partition_point(|&x| x < b)
    }

    /// The byte offset in `view` of code point `k`.
    fn view_byte(&self, k: usize) -> usize {
        self.view_at.get(k).copied().unwrap_or(self.view.len())
    }

    /// The code-point index of byte `b` of `code`.
    pub(super) fn code_index(&self, b: usize) -> usize {
        self.code_ch.index(b)
    }

    /// The character of `view` at code point `k`.
    pub(super) fn view_at(&self, k: usize) -> Option<char> {
        self.view_ch.get(k).copied()
    }

    /// True when code point `at` sits inside a string or a comment.
    pub(super) fn is_text(&self, at: usize) -> bool {
        self.view_ch.get(at).copied() != self.code_ch.at(at)
    }

    /// The arguments of the call whose name ends at `at`.
    pub(super) fn call(&mut self, at: usize) -> Vec<Part> {
        let at = self.skip_space(at);
        let paren = self.view_at(at) == Some('(');
        self.read(if paren { at + 1 } else { at }, paren)
    }

    fn read(&mut self, at: usize, paren: bool) -> Vec<Part> {
        let given = self.budget.max(LEAST);
        self.left = given;
        let parts = self.arguments(at, paren, 0);
        self.budget -= given - self.left;
        parts
    }

    /// What this program binds `name` to, when that is a literal; else empty.
    pub(super) fn bound(&mut self, name: &str) -> Vec<Part> {
        if let Some(parts) = self.names.get(name) {
            return parts.clone();
        }
        let parts = self.find_bound(name);
        self.names.insert(name.to_owned(), parts.clone());
        parts
    }

    fn find_bound(&mut self, name: &str) -> Vec<Part> {
        if self.assigned.is_none() {
            // One pass for every name: a pass for each is quadratic in a
            // program that hands a new name to each of its calls.
            self.assigned = Some(self.assignments());
        }
        let ends = self
            .assigned
            .as_ref()
            .and_then(|a| a.get(name))
            .cloned()
            .unwrap_or_default();
        for at in ends {
            let start = self.skip_space(at);
            let parts = self.read(start, false);
            if parts.first().is_some_and(|p| !p.0.is_empty()) {
                return parts;
            }
        }
        Vec::new()
    }

    /// Each assigned name with the indices just past its `=`.
    fn assignments(&self) -> HashMap<String, Vec<usize>> {
        let mut out: HashMap<String, Vec<usize>> = HashMap::new();
        for (name, end) in assigned(&self.view) {
            out.entry(name.to_owned())
                .or_default()
                .push(self.view_index(end));
        }
        out
    }

    fn skip_space(&self, mut at: usize) -> usize {
        while matches!(self.view_at(at), Some(' ' | '\t')) && !self.strings.contains_key(&at) {
            at += 1;
        }
        at
    }

    fn arguments(&mut self, start: usize, paren: bool, depth: usize) -> Vec<Part> {
        let mut out: Vec<Part> = Vec::new();
        let mut piece = Piece::default();
        let mut stack: Vec<char> = Vec::new();
        let mut i = start;
        while let Some(c) = self.view_at(i).filter(|_| self.left > 0) {
            self.left -= 1;
            if let Some(&end) = self.strings.get(&i) {
                let value = self.value(i, end);
                piece.literal(value, self.language);
                i = end;
                continue;
            }
            if let Some(&end) = self.comments.get(&i) {
                i = end;
                continue;
            }
            if c == '{' || ((c == '(' || c == '[') && piece.is_option()) {
                let close = matching(&self.view_ch, i, self.left);
                self.left -= isize::try_from(close - i).unwrap_or(isize::MAX);
                if c == '{'
                    && depth < MAX_DEPTH
                    && let Some(after) = self.argv_list(i, close)
                {
                    let inner = self.arguments(after, true, depth + 1);
                    out.extend(inner);
                }
                i = close;
                continue;
            }
            if c == '(' || c == '[' {
                piece.end(&mut out, true);
                stack.push(c);
            } else if matches!(c, ')' | ']' | '}') {
                piece.end(&mut out, false);
                if stack.pop().is_none() {
                    return out;
                }
                if c == ']'
                    && stack.is_empty()
                    && !out.is_empty()
                    && self.view_at(self.skip_space(i + 1)) == Some(',')
                {
                    // A list IS the argv; what follows it is options, a
                    // callback or an environment.
                    return out;
                }
            } else if c == ',' {
                piece.end(&mut out, false);
            } else if !paren && stack.is_empty() && ends_call(self.language, &self.view_ch, i) {
                break;
            } else {
                piece.other.push(c);
            }
            i += 1;
        }
        piece.end(&mut out, false);
        out
    }

    /// The value of the string from `start` to `end`.
    fn value(&self, start: usize, end: usize) -> String {
        let raw: Vec<char> = (start..end).filter_map(|k| self.code_ch.at(k)).collect();
        string_value(&raw, self.language)
    }

    /// `_ARGV_LIST.search(view, i, close)`: the index past the `[` of an
    /// `args:` or `cmd:` list inside the braces at `i`.
    fn argv_list(&self, i: usize, close: usize) -> Option<usize> {
        let rx = re(&ARGV_LIST)?;
        let hay = self.view.get(..self.view_byte(close))?;
        let m = rx.find_at(hay, self.view_byte(i))?;
        Some(self.view_index(m.end()))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "call_arguments_tests.rs"]
mod tests;
