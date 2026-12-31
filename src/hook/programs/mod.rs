//! Does the program an interpreter is handed WRITE a path, or only read it?
//!
//! `python3 -c 'json.load(open(p))'` names a settings file and reads it. This
//! answers, for one statement and one path, whether the path is written:
//!
//! ```text
//! source      what program the statement runs — `-c`/`-e`/`--eval` code, a
//!             here-string, a here-document, or text piped from `echo`/`printf`;
//!             the grammar's `program_source`
//! python      Python, read through a parser of its own
//! scripted    Perl, Ruby, JavaScript and PHP, read by a token scan
//! ```
//!
//! A program that cannot be recovered, or is in a language not read here,
//! WRITES. This is `hooks/keyless_hooks/programs/`.

pub mod python;
pub mod scripted;
mod scripted_open;

use crate::hook::shell::program_source::{Language, Source, source_of};
use crate::hook::shell::{Heredoc, candidate_operands};

/// One statement's program, asked about one path at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub source: Source,
}

impl Program {
    /// Nothing in the statement supplies the program; it is read from stdin.
    #[must_use]
    pub fn stdin(&self) -> bool {
        self.source.stdin
    }

    /// `fed`: this program completed with what a pipe feeds it.
    #[must_use]
    pub fn fed(&self, text: Option<String>) -> Program {
        Program {
            source: self.source.clone().fed(text),
        }
    }

    /// `writes`: true when this program may write a path `names` accepts.
    /// `names(value)` answers for one string the program holds: does it denote
    /// the path, or a directory above or below it?
    pub fn writes(&self, names: &dyn Fn(&str) -> bool) -> bool {
        let src = &self.source;
        if !src.known || src.inplace || src.stdin {
            return true;
        }
        src.texts.iter().any(|text| {
            if src.language == Language::Python {
                python::writes(text, names)
            } else {
                scripted::writes(src.language, text)
            }
        })
    }

    /// `candidates`: every string in the program text that could name a file.
    #[must_use]
    pub fn candidates(&self) -> Vec<String> {
        let mut out = Vec::new();
        for text in &self.source.texts {
            let blanked = text.replace(['\'', '"', '`'], " ");
            out.extend(candidate_operands(&blanked).into_iter().map(str::to_owned));
        }
        out
    }

    /// `spelled`: the program's texts, joined by newlines.
    #[must_use]
    pub fn spelled(&self) -> String {
        self.source.texts.join("\n")
    }
}

/// `program_of`: the [`Program`] this statement runs, or `None` for a head
/// that is not an interpreter read here.
#[must_use]
pub fn program_of(stmt: &str, head: &str, doc: Option<&Heredoc>) -> Option<Program> {
    source_of(stmt, head, doc).map(|source| Program { source })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "tests.rs"]
mod tests;
