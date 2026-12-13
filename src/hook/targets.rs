//! What a file's own reader does with `${NAME}` — the whole basis of the
//! rewrite.
//!
//! The port of `hooks/keyless_hooks/targets.py`. `KL-WRITE` replaces a
//! credential literal with `${NAME}`, which repairs a file whose reader expands
//! the reference and breaks one whose reader does not:
//!
//! | class | the file | rewriting it |
//! | --- | --- | --- |
//! | [`ReaderClass::Expands`] | its reader substitutes `${NAME}` | repairs it |
//! | [`ReaderClass::Inert`] | prose and plain data | costs nothing |
//! | [`ReaderClass::Opaque`] | a program, a manifest, a data document | breaks it |
//!
//! An unknown extension is opaque, the direction that fails safe: a message
//! instead of a substitution, never a corrupted file reported as repaired.

use super::pyos;

/// How a file's reader treats `${NAME}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderClass {
    Expands,
    Inert,
    Opaque,
}

impl ReaderClass {
    /// Python's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReaderClass::Expands => "expands",
            ReaderClass::Inert => "inert",
            ReaderClass::Opaque => "opaque",
        }
    }
}

/// Extensions whose documented reader expands `${NAME}`.
const EXPANDS_EXT: &[&str] = &[
    ".env",
    ".envrc",
    ".sh",
    ".bash",
    ".zsh",
    ".ksh",
    ".profile",
    ".bashrc",
    ".zshrc",
    ".yml",
    ".yaml",
    ".ini",
    ".cfg",
    ".conf",
    ".config",
    ".properties",
    ".toml",
    ".service",
    ".tf",
    ".tfvars",
    ".env-cmdrc",
];

/// Whole basenames whose reader expands.
const EXPANDS_NAME: &[&str] = &[
    "Dockerfile",
    "Containerfile",
    "Makefile",
    "GNUmakefile",
    "makefile",
    "Procfile",
    "Justfile",
    "justfile",
    "Jenkinsfile",
    ".env",
    ".envrc",
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".zprofile",
];

/// Prose and plain data. `.json` is deliberately absent: a program parses it
/// and uses a bare `${NAME}` verbatim.
const INERT_EXT: &[&str] = &[
    ".md",
    ".mdx",
    ".markdown",
    ".rst",
    ".txt",
    ".text",
    ".log",
    ".csv",
    ".tsv",
    ".adoc",
    ".org",
];

/// `(basename, extension)`: `.env.local` reads as `.env`, because its reader
/// is dotenv whatever the suffix.
fn split(path: &str) -> (&str, String) {
    let base = pyos::basename(path);
    if base.starts_with(".env") {
        return (base, ".env".to_owned());
    }
    (base, pyos::splitext(base).1.to_lowercase())
}

/// The class of one path. An empty path is opaque.
#[must_use]
pub fn reader_class(path: &str) -> ReaderClass {
    let (base, ext) = split(path);
    if base.is_empty() {
        ReaderClass::Opaque
    } else if EXPANDS_NAME.contains(&base) || EXPANDS_EXT.contains(&ext.as_str()) {
        ReaderClass::Expands
    } else if INERT_EXT.contains(&ext.as_str()) {
        ReaderClass::Inert
    } else {
        ReaderClass::Opaque
    }
}

/// True when the file's own reader resolves `${NAME}`.
#[must_use]
pub fn expands(path: &str) -> bool {
    reader_class(path) == ReaderClass::Expands
}

/// True when substituting `${NAME}` leaves a file that still works.
#[must_use]
pub fn rewritable(path: &str) -> bool {
    matches!(
        reader_class(path),
        ReaderClass::Expands | ReaderClass::Inert
    )
}

#[cfg(test)]
mod tests {
    use super::{ReaderClass, expands, reader_class, rewritable};

    #[test]
    fn each_class_is_reached() {
        assert_eq!(reader_class(".env.local"), ReaderClass::Expands);
        assert_eq!(reader_class("/x/prod.ENV"), ReaderClass::Expands);
        assert_eq!(reader_class("Dockerfile"), ReaderClass::Expands);
        assert_eq!(reader_class("notes.md"), ReaderClass::Inert);
        assert_eq!(reader_class("a.ts"), ReaderClass::Opaque);
        assert_eq!(reader_class("dir/"), ReaderClass::Opaque);
        assert!(rewritable("a.txt") && !expands("a.txt"));
        assert!(!rewritable("a.json"));
    }
}
