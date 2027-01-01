//! The shell grammar the checks read a command through: which statement is
//! which, what its head is, which words are operands, which texts the shell will
//! run, and which variables a command binds to a literal.
//!
//! This is the Python pack's `shellview`, `shellglob`, `languages`, `executed`,
//! `bindings`, `pattern_token`, `process_calls`, `call_arguments` and
//! `programs.source`/`programs.shellword`, ported function for function and held to them
//! call for call by `tests/hook_grammar.rs` on every input the battery and the
//! generated corpora feed them (`hooks/tests/export_grammar.py`). It is
//! infrastructure, not a check: nothing here decides a verdict.
//!
//! Every trigger answers two questions that look like one: *is this an act, or
//! a mention of the act*, and *what exactly is it acting on*. They need two
//! views of the same string:
//!
//! ```text
//! stripped   quoted spans and heredoc bodies blanked  -> detect the ACT
//! raw        nothing blanked                          -> read the OPERANDS
//! ```
//!
//! # Offsets are bytes
//!
//! Python counts a string in code points and this module counts it in UTF-8
//! bytes, so every offset it takes or returns is a byte offset into the string
//! it was computed on, and always lands on a character boundary. A view blanks
//! a character with as many spaces as that character has bytes, so a byte
//! offset into a view is the same byte offset into the raw text: a check
//! matches on one and slices the other, exactly as the Python checks do. Python
//! blanks a character with one space; the two views differ only in how many
//! spaces stand where a multi-byte character was, and nothing in the grammar
//! counts spaces.
//!
//! Python's "none" spellings become types: an offset of `-1` is `None`, and a
//! head of `""` with an end of `-1` is `None`. A head of `""` that Python
//! returns as a name is still `""` here.
//!
//! # Whitespace is Python's
//!
//! `str.isspace()` and `re`'s `\s` on a `str` count U+001C to U+001F as
//! whitespace; Unicode's `White_Space`, which Rust's `char::is_whitespace` and
//! `regex`'s `\s` follow, does not. A shell does not either, but parity is the
//! rule until the Python engine is gone, so [`text::py_space`] is the one
//! definition, and the corpus holds Python's whole set to prove it.
//!
//! # Patterns
//!
//! Every pattern is compiled with the `regex` crate, which has no lookaround and
//! no backreference: the plain ones are in [`patterns`], and the five
//! lookarounds and the one backreference the Python modules use are each
//! rewritten in [`lookarounds`] as a match plus an explicit test, beside the
//! reasoning that makes the rewrite exact. `tests/hook_grammar.rs` runs each
//! rewrite against Python's own `re` on every input the corpora give it. The
//! process-call patterns carry lookarounds of their own, rewritten the same way
//! beside them in `process_patterns` and `program_tokens`, and held to Python
//! through every `command_texts` call the corpora make.

pub mod argv_exec;
mod argv_patterns;
pub mod arithmetic;
pub mod assignment;
pub mod bindings;
mod call_arguments;
mod call_piece;
mod call_text;
pub mod delegation;
pub mod dollar_quotes;
pub mod executed;
pub mod expansion;
pub mod glob;
pub mod head;
mod head_options;
pub mod head_walk;
pub mod heredoc;
mod heredoc_context;
pub mod heredoc_lex;
mod heredoc_word;
pub mod languages;
pub mod lookarounds;
pub mod operands;
pub mod pattern_token;
pub mod patterns;
pub mod payloads;
mod process_call_sites;
pub mod process_calls;
pub mod process_commands;
mod process_patterns;
mod program_options;
pub mod program_source;
mod program_tokens;
pub mod quoting;
pub mod shellword;
pub mod statement;
pub mod substitution;
pub mod text;
mod wrapper_table;
pub mod wrappers;

pub use arithmetic::arithmetic_end;
pub use assignment::assignment_split;
pub use bindings::{Binding, literal_bindings, only_reads_elsewhere, resolve};
pub use delegation::{
    DELEGATING_OPERANDS, FD_HEADS, FD_OPERANDS, delegated_head, delegated_heads, delegated_ranges,
    delegated_spans, may_delegate,
};
pub use executed::{
    Starts, WalkPlaces, command_texts, command_texts_in, executed_view, executed_view_with,
    fed_bodies, place_at, work_bound,
};
pub use expansion::{EXPAND_LIMIT, MAX_GROWTH, expand_local_assignments, expansion};
pub use glob::{
    LOCAL_SHELLS, REMOTE_FS, SELF_GLOBBING, is_string_wrapper, keeps_glob, local_shell_payloads,
    may_hand_a_string, runs_local_shell_code, shell_globs,
};
pub use head::{
    CommandString, Head, HeadWalk, Reading, Walk, Word, head_of, head_or_wrapper, head_readings,
    head_walk, is_wrapper, option_values, rest_after_head, walk_head, wrapper_command_strings,
};
pub use heredoc::{Heredoc, heredocs, strip_heredocs, stripped};
pub use languages::{BACKTICK_RUNS_SHELL, FOREIGN, is_foreign, runs_inline_code};
pub use operands::{
    candidate_operands, file_operands, file_operands_spanned, first_positional, positional_span,
};
pub use pattern_token::{Lists, is_unmistakable_regex, pattern_token_start, received};
pub use payloads::{code_words, interpreter_payloads, interpreter_payloads_at};
pub use process_calls::{may_start_a_process, shell_commands};
pub use process_commands::{process_commands, process_commands_at};
pub use program_source::{Language, Source, source_of};
pub use quoting::{is_wholly_quoted, raw_words, strip_quoted, tokens, unquote, words};
pub use shellword::{produced_program, shell_value};
pub use statement::{separator_positions, statement_spans, statements, statements_before};
pub use substitution::{flatten_substitutions, substitution_payloads, substitution_spans};

use std::collections::{BTreeSet, HashSet};
use std::hash::BuildHasher;

/// A set of program names: the interpreters, the pattern tools, a check's own
/// list. The grammar only ever asks whether a name is in one.
pub trait Names {
    fn has(&self, name: &str) -> bool;
}

impl<T: AsRef<str>> Names for &[T] {
    fn has(&self, name: &str) -> bool {
        self.iter().any(|n| n.as_ref() == name)
    }
}

impl<T: AsRef<str>, const N: usize> Names for [T; N] {
    fn has(&self, name: &str) -> bool {
        self.iter().any(|n| n.as_ref() == name)
    }
}

impl<T: AsRef<str>> Names for Vec<T> {
    fn has(&self, name: &str) -> bool {
        self.iter().any(|n| n.as_ref() == name)
    }
}

impl<S: BuildHasher> Names for HashSet<String, S> {
    fn has(&self, name: &str) -> bool {
        self.contains(name)
    }
}

impl Names for BTreeSet<String> {
    fn has(&self, name: &str) -> bool {
        self.contains(name)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
