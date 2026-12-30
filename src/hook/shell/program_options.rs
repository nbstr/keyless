//! The interpreter's own options on a statement: which word carries the
//! program, which is a script, and where the program is read from instead.
//! [`super::program_source`] turns what this finds into a [`super::program_source::Source`].

use super::program_source::{Language, redirect_kind};

const JS_CODE_LONG: &[&str] = &["--eval", "--print"];
const JS_VALUE_LONG: &[&str] = &[
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "--input-type",
    "--conditions",
];
const PY_VALUE_LONG: &[&str] = &["--check-hash-based-pycs"];

impl Language {
    /// Short-option letters that consume the REST of their word or, when
    /// nothing is attached, the next word. The code letters are handled apart.
    fn takes_value(self) -> &'static str {
        match self {
            Language::Python => "WX",
            Language::Perl => "MmIxdDCF",
            Language::Ruby => "rICEFKWx",
            Language::Js => "r",
            Language::Php => "dcfz",
            Language::Opaque => "",
        }
    }

    /// The letters that carry inline code.
    fn code_letters(self) -> &'static str {
        match self {
            Language::Python => "c",
            Language::Perl => "eE",
            Language::Ruby | Language::Opaque => "e",
            Language::Js => "ep",
            Language::Php => "rBRE",
        }
    }

    /// Letters that take an attached run of digits and nothing else (`-l0`,
    /// `-0777`).
    fn digit_letters(self) -> &'static str {
        match self {
            Language::Perl => "l0",
            Language::Ruby => "0",
            Language::Python | Language::Js | Language::Php | Language::Opaque => "",
        }
    }
}

/// What the words after the head said about the program.
#[derive(Debug, Default)]
pub(super) struct Seen<'a> {
    /// The words that carry inline code, raw.
    pub code: Vec<String>,
    pub script: bool,
    pub dash: bool,
    pub herestring: Option<&'a str>,
    pub heredoc: bool,
    pub stdin_file: bool,
    pub inplace: bool,
    /// True when a word could not be read with confidence.
    pub unknown: bool,
    options_done: bool,
}

/// Walk the words after `head`. Stops at the first word it cannot read, with
/// `unknown` set and everything seen before it kept.
pub(super) fn walk<'a>(language: Language, head: &str, toks: &[&'a str]) -> Seen<'a> {
    let mut seen = Seen::default();
    let deno_eval = language == Language::Js && head == "deno";
    let mut deno_seen_eval = false;
    let mut i = 0;
    while let Some(&tok) = toks.get(i) {
        i += 1;
        if let Some((kind, attached)) = redirect_kind(tok) {
            let mut operand = attached;
            if attached.is_empty()
                && kind != "<<"
                && let Some(&next) = toks.get(i)
            {
                operand = next;
                i += 1;
            }
            match kind {
                "<<<" => seen.herestring = Some(operand),
                "<<" => seen.heredoc = true,
                "<" => seen.stdin_file = true,
                _ => {}
            }
            continue;
        }
        if !seen.code.is_empty() || seen.script || seen.dash {
            // Every word after the program is the program's argv, except Perl
            // and Ruby, which keep reading their own switches after `-e`.
            if matches!(language, Language::Perl | Language::Ruby | Language::Php)
                && !seen.code.is_empty()
                && !seen.options_done
                && tok.starts_with('-')
                && tok != "-"
            {
                match short_options(language, tok, toks, i, &mut seen) {
                    Some(next) => i = next,
                    None => return unknown(seen),
                }
            }
            continue;
        }
        if deno_eval {
            if !deno_seen_eval {
                if tok == "eval" {
                    deno_seen_eval = true;
                    continue;
                }
                if tok.starts_with('-') {
                    continue;
                }
                return unknown(seen);
            }
            if !tok.starts_with('-') {
                seen.code.push(tok.to_owned());
            }
            continue;
        }
        if seen.options_done || !tok.starts_with('-') || tok == "-" {
            if tok == "-" {
                seen.dash = true;
            } else {
                seen.script = true;
            }
            continue;
        }
        if tok == "--" {
            seen.options_done = true;
            continue;
        }
        if tok.starts_with("--") {
            let (word, value) = match tok.split_once('=') {
                Some((w, v)) => (w, Some(v)),
                None => (tok, None),
            };
            if language == Language::Js && JS_CODE_LONG.contains(&word) {
                if let Some(value) = value {
                    seen.code.push(value.to_owned());
                } else if let Some(&next) = toks.get(i) {
                    seen.code.push(next.to_owned());
                    i += 1;
                }
                continue;
            }
            if value.is_none()
                && ((language == Language::Js && JS_VALUE_LONG.contains(&word))
                    || (language == Language::Python && PY_VALUE_LONG.contains(&word)))
            {
                i += 1;
            }
            continue;
        }
        match short_options(language, tok, toks, i, &mut seen) {
            Some(next) => i = next,
            None => return unknown(seen),
        }
    }
    seen
}

fn unknown(mut seen: Seen<'_>) -> Seen<'_> {
    seen.unknown = true;
    seen
}

/// Walk one bundled short-option word. The index of the next word to read, or
/// `None` when the word cannot be read with confidence.
fn short_options(
    language: Language,
    tok: &str,
    toks: &[&str],
    mut i: usize,
    seen: &mut Seen<'_>,
) -> Option<usize> {
    let letters: Vec<char> = tok.chars().skip(1).collect();
    let mut k = 0;
    while let Some(&letter) = letters.get(k) {
        let tail: String = letters.iter().skip(k + 1).collect();
        if language.code_letters().contains(letter) {
            if !tail.is_empty() {
                seen.code.push(tail);
            } else if let Some(&next) = toks.get(i) {
                seen.code.push(next.to_owned());
                i += 1;
            } else {
                return None;
            }
            return Some(i);
        }
        if letter == 'm' && language == Language::Python {
            // `python3 -m <module>` runs a module this cannot read.
            return None;
        }
        if letter == 'i' && matches!(language, Language::Perl | Language::Ruby) {
            seen.inplace = true;
            return Some(i);
        }
        if language.takes_value().contains(letter) {
            if tail.is_empty() && i < toks.len() {
                i += 1;
            }
            return Some(i);
        }
        if language.digit_letters().contains(letter) {
            k += 1;
            while letters
                .get(k)
                .is_some_and(|c| "0123456789abcdefxABCDEF".contains(*c))
            {
                k += 1;
            }
            continue;
        }
        k += 1;
    }
    Some(i)
}
