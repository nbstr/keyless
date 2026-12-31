//! Which text a statement hands an interpreter as its PROGRAM.
//!
//! `python3 -c '<code>' a b`, `perl -ne '<code>' f`, `node -e '<code>'`,
//! `python3 - <<'EOF'`, `python3 <<< '<code>'` and `echo '<code>' | python3`
//! all run code that is not in the statement as a shell command line. This
//! recovers that code, decoded as the interpreter will receive it, and says what
//! else the statement told the interpreter: whether the program is `known` at
//! all (a script file, a module or a program read from a file is not), whether
//! Perl's or Ruby's `-i` rewrites every file operand (`inplace`), and whether
//! the program is read from `stdin`, which only the caller can complete through
//! [`Source::fed`]. Only the languages in [`LANGUAGE`] are read.

use super::head::rest_after_head;
use super::heredoc::Heredoc;
use super::patterns::redirect_token_end;
use super::program_options::walk;
use super::quoting::words;
use super::shellword::shell_value;
use super::text::{from, py_strip, sub};

/// A language a program is written in, as far as this grammar reads one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Python,
    Perl,
    Ruby,
    Js,
    Php,
    /// AppleScript, which is never parsed: any program it runs is opaque.
    Opaque,
}

/// The interpreters whose program this reads, and its language.
pub const LANGUAGE: &[(&str, Language)] = &[
    ("python", Language::Python),
    ("python2", Language::Python),
    ("python3", Language::Python),
    ("perl", Language::Perl),
    ("ruby", Language::Ruby),
    ("node", Language::Js),
    ("bun", Language::Js),
    ("deno", Language::Js),
    ("php", Language::Php),
    ("osascript", Language::Opaque),
];

/// The language `head` runs, when it is one of [`LANGUAGE`].
pub fn language_of(head: &str) -> Option<Language> {
    LANGUAGE.iter().find(|(h, _)| *h == head).map(|(_, l)| *l)
}

/// The program one statement runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub language: Language,
    pub texts: Vec<String>,
    pub known: bool,
    pub inplace: bool,
    pub stdin: bool,
}

impl Source {
    fn new(language: Language) -> Self {
        Source {
            language,
            texts: Vec::new(),
            known: true,
            inplace: false,
            stdin: false,
        }
    }

    /// This source completed with the program a pipe feeds it, or left unknown
    /// when nothing recoverable does.
    pub fn fed(self, program: Option<String>) -> Source {
        if !self.stdin {
            return self;
        }
        let mut done = Source::new(self.language);
        done.inplace = self.inplace;
        match program {
            None => done.known = false,
            Some(program) => done.texts = vec![program],
        }
        done
    }
}

/// The index in `docs` of the here-document a statement opens, from the
/// here-documents of the raw text the statement was cut from.
pub fn doc_for(stmt: &str, docs: &[&Heredoc]) -> Option<usize> {
    if !stmt.contains("<<") {
        return None;
    }
    let key = py_strip(stmt);
    if key.is_empty() {
        return None;
    }
    docs.iter().position(|doc| doc.opener.contains(key))
}

/// The kind of a redirect word, `<<<`, `<<`, `<` or `>`, and its attached
/// operand; `None` for a word that is no redirect.
pub fn redirect_kind(tok: &str) -> Option<(&'static str, &str)> {
    let end = redirect_token_end(tok)?;
    let op = sub(tok, 0, end).trim_start_matches(|c: char| c.is_ascii_digit());
    let kind = match op {
        "<<<" => "<<<",
        "<<" => "<<",
        "<" | "<&" => "<",
        _ => ">",
    };
    Some((kind, from(tok, end)))
}

/// The program this statement runs, or `None` when `head` is not a language
/// this module reads. `doc` is the here-document the statement opens.
pub fn source_of(stmt: &str, head: &str, doc: Option<&Heredoc>) -> Option<Source> {
    let language = language_of(head)?;
    let rest = rest_after_head(stmt);
    let toks: Vec<&str> = words(rest)
        .into_iter()
        .map(|(a, b)| sub(rest, a, b))
        .collect();
    let seen = walk(language, head, &toks);
    let mut src = Source::new(language);
    src.inplace = seen.inplace;
    if seen.unknown || seen.script {
        src.known = false;
        return Some(src);
    }
    if !seen.code.is_empty() {
        for word in &seen.code {
            match shell_value(word) {
                Some(value) => src.texts.push(value),
                None => {
                    src.known = false;
                    return Some(src);
                }
            }
        }
        return Some(src);
    }
    if let Some(herestring) = seen.herestring {
        match shell_value(herestring) {
            Some(value) => src.texts.push(value),
            None => src.known = false,
        }
        return Some(src);
    }
    if seen.heredoc {
        match doc {
            Some(doc) => src.texts.push(doc.body.clone()),
            None => src.known = false,
        }
        return Some(src);
    }
    if seen.stdin_file {
        src.known = false;
        return Some(src);
    }
    src.stdin = true;
    Some(src)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "program_source_tests.rs"]
mod tests;
