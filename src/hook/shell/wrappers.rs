//! The option grammar of every wrapper word: a program that TAKES a command.
//!
//! The head of `sudo -u x op read …` is `op`. A walk that knows `sudo` is a
//! wrapper but not that `-u` takes a value reads `x` as the command, and every
//! check keyed on the head then judges the wrong program.
//!
//! This is the Python pack's `wrappers` table, row for row; `tests/hook_grammar.rs`
//! holds the two equal through `tests/hook_grammar/wrappers.json`. Each row is
//! the UNION of the wrapper's macOS, GNU, util-linux and procps variants:
//!
//! ```text
//! an option that takes a value in every variant that has it   -> Value
//! one that takes no value in any variant                      -> Flag
//! one that takes a value in one variant and none in another   -> Ambiguous
//! ```
//!
//! A variant that lacks an option refuses to run at all, so reading it as a
//! value can only hide a command that never executes. Ambiguous and unknown
//! options have no single right reading, and the head walk takes BOTH.

use super::patterns::Pattern;
pub use super::wrapper_table::GRAMMAR;
use super::wrapper_table::TIMEOUT_SHAPE_SOURCE;

/// What an option does with the word after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Takes no value.
    Flag,
    /// Takes a value: attached, or the next word.
    Value,
    /// Takes a value only when ATTACHED: GNU `xargs -i[R]`.
    Optional,
    /// Takes a value that is itself a command line: `su -c`, `env -S`.
    Str,
    /// Takes a value in one variant and none in another.
    Ambiguous,
    /// Not in the grammar.
    Unknown,
}

impl Kind {
    /// The name the Python table uses.
    pub fn python(self) -> &'static str {
        match self {
            Kind::Flag => "flag",
            Kind::Value => "value",
            Kind::Optional => "optional",
            Kind::Str => "string",
            Kind::Ambiguous => "ambiguous",
            Kind::Unknown => "unknown",
        }
    }
}

/// Short options by kind, each a string of letters.
#[derive(Debug, Default)]
pub struct Short {
    pub flags: &'static str,
    pub values: &'static str,
    pub optional: &'static str,
    pub strings: &'static str,
    pub ambiguous: &'static str,
}

/// Long options by kind.
#[derive(Debug, Default)]
pub struct Long {
    pub flags: &'static [&'static str],
    pub values: &'static [&'static str],
    pub optional: &'static [&'static str],
    pub strings: &'static [&'static str],
}

/// One wrapper's options and positionals, under the wrapper's name.
///
/// `positionals` counts the words the wrapper consumes BEFORE the command:
/// `timeout DURATION`, `chroot NEWROOT`, `flock FILE`, `su LOGIN`, `script
/// FILE`. `shape`, when set, is what a well-formed positional looks like (the
/// Python pattern, as written); a word that does not match is ALSO read as the
/// command. `strings_after` names wrappers that accept a command-string option
/// AFTER their positional (`flock FILE -c CMD`). `drops_positional` lists the
/// short options that turn the positional off (`runuser -u USER CMD`).
/// `numeric_option` is `nice -5`. `args_are_string` is `watch`, which joins its
/// arguments and hands them to `sh -c`.
#[derive(Debug)]
pub struct Grammar {
    pub wrapper: &'static str,
    pub short: Short,
    pub long: Long,
    pub positionals: usize,
    pub shape: Option<&'static str>,
    pub strings_after: bool,
    pub drops_positional: &'static str,
    pub numeric_option: bool,
    pub args_are_string: bool,
}

impl Grammar {
    /// The kind of short option `letter`. Python builds its dict flags first
    /// and ambiguous last, so a letter named twice takes its LAST kind; the
    /// lookup runs in reverse to answer the same.
    pub fn short_kind(&self, letter: char) -> Kind {
        let s = &self.short;
        [
            (s.ambiguous, Kind::Ambiguous),
            (s.strings, Kind::Str),
            (s.optional, Kind::Optional),
            (s.values, Kind::Value),
            (s.flags, Kind::Flag),
        ]
        .into_iter()
        .find(|(letters, _)| letters.contains(letter))
        .map_or(Kind::Unknown, |(_, kind)| kind)
    }

    /// The kind of long option `--name`, by the same precedence.
    pub fn long_kind(&self, name: &str) -> Kind {
        let l = &self.long;
        [
            (l.strings, Kind::Str),
            (l.optional, Kind::Optional),
            (l.values, Kind::Value),
            (l.flags, Kind::Flag),
        ]
        .into_iter()
        .find(|(names, _)| names.contains(&name))
        .map_or(Kind::Unknown, |(_, kind)| kind)
    }

    /// True when `word` has the shape of this wrapper's positional, or the
    /// wrapper names no shape. Python's `re.match(shape, word)`, with its `$`
    /// spelled `\n?$`; built only for a statement that reaches a shaped
    /// positional, which is `timeout`'s duration alone.
    pub fn fits_shape(&self, word: &str) -> bool {
        if self.shape.is_none() {
            return true;
        }
        TIMEOUT_SHAPE.as_ref().is_some_and(|r| r.is_match(word))
    }
}

/// `timeout`'s duration, Python's pattern with `$` spelled `\n?$`.
static TIMEOUT_SHAPE: Pattern =
    Pattern::new(|| regex::Regex::new(&TIMEOUT_SHAPE_SOURCE.replace('$', r"\n?$")).ok());

impl Short {
    pub(super) const NONE: Short = Short {
        flags: "",
        values: "",
        optional: "",
        strings: "",
        ambiguous: "",
    };
}

impl Long {
    pub(super) const NONE: Long = Long {
        flags: &[],
        values: &[],
        optional: &[],
        strings: &[],
    };
}

impl Grammar {
    pub(super) const NONE: Grammar = Grammar {
        wrapper: "",
        short: Short::NONE,
        long: Long::NONE,
        positionals: 0,
        shape: None,
        strings_after: false,
        drops_positional: "",
        numeric_option: false,
        args_are_string: false,
    };
}

/// The grammar of wrapper `name`, if it is one.
pub fn grammar(name: &str) -> Option<&'static Grammar> {
    GRAMMAR.iter().find(|g| g.wrapper == name)
}

/// True when `name` TAKES a command as its argument: `env`, `sudo`, `timeout`.
pub fn is_wrapper(name: &str) -> bool {
    grammar(name).is_some()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "wrappers_tests.rs"]
mod tests;
