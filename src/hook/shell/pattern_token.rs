//! Which word of a statement is a PATTERN, and when that pattern cannot be a
//! path. `file_read` asks both of every pattern tool (`grep`, `sed`, `jq`,
//! `git grep`); they live here because they are about shell WORDS, not about
//! credentials.

use super::Names;
use super::heredoc::strip_heredocs;
use super::lookarounds::has_unescaped_dquote;
use super::operands::positional_span;
use super::patterns::dq_unescape;
use super::quoting::{is_wholly_quoted, unquote, words};
use super::text::sub;

/// The three lists [`pattern_token_start`] reads.
#[derive(Clone, Copy)]
pub struct Lists<'a> {
    pub interpreters: &'a dyn Names,
    pub pattern_tools: &'a dyn Names,
    pub pattern_subcommands: &'a dyn Names,
}

/// Byte offset of the word holding this statement's PATTERN argument.
///
/// `None` means "exempt nothing", and every path that cannot answer returns it:
/// an unrecognised head, a pattern supplied by `-e`/`-f`, a statement with no
/// positional. That is the direction that fails toward blocking.
///
/// An INTERPRETER is refused the exemption: its first positional is a script
/// it opens and runs, and it sits on `pattern_tools` for its `-c`/`-e` payload
/// alone. Without this clause `python3 .n*` earns the exemption and its glob is
/// never expanded.
pub fn pattern_token_start(stmt: &str, head: &str, lists: Lists<'_>) -> Option<usize> {
    if head.is_empty() || lists.interpreters.has(head) {
        return None;
    }
    if lists.pattern_tools.has(head) {
        return positional_span(stmt, 0).map(|(_, at)| at);
    }
    // A head whose own first positional is a subcommand: `git grep <re>`. The
    // pair must be on the list; `git` alone never earns the exemption, or `git
    // show HEAD:.npmrc` would earn it too.
    let (sub_word, _) = positional_span(stmt, 0)?;
    if !sub_word.is_empty() && lists.pattern_subcommands.has(&format!("{head} {sub_word}")) {
        return positional_span(stmt, 1).map(|(_, at)| at);
    }
    None
}

/// The text a program receives for a WHOLLY quoted word, or `None` for
/// anything else: unquoted, partly quoted (`'a'b`), or a quote that closes
/// early (`'a'b'c'`), because only a wholly quoted word has one answer that
/// does not depend on how the shell splices its pieces.
pub fn received(tok: &str) -> Option<String> {
    if !is_wholly_quoted(tok) {
        return None;
    }
    let inner = unquote(tok);
    if tok.starts_with('\'') {
        return (!inner.contains('\'')).then(|| inner.to_owned());
    }
    if has_unescaped_dquote(inner) {
        return None;
    }
    Some(dq_unescape(inner))
}

/// True when the word at byte `start` reaches its program carrying a BACKSLASH.
///
/// `grep 'vibe-agent\.env' log` hands grep `\.env` at the end of its pattern,
/// and the candidate `.env` carved out of it names no file the call opens. Had
/// the positional walk misread that word and it were really a path, the file
/// it names carries a literal backslash. Unquoted, the shell removes the
/// backslash (`grep EMAIL= e2e\.env` opens `e2e.env`), so an unquoted word never
/// qualifies, and neither does a partly quoted one.
pub fn is_unmistakable_regex(stmt: &str, start: Option<usize>) -> bool {
    let Some(start) = start else {
        return false;
    };
    let body = strip_heredocs(stmt);
    words(&body)
        .into_iter()
        .find(|&(a, _)| a == start)
        .is_some_and(|(a, b)| received(sub(&body, a, b)).is_some_and(|r| r.contains('\\')))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "pattern_token_tests.rs"]
mod tests;
