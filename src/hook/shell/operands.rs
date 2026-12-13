//! Operands: the words of a statement that could name a file, and the one
//! positional word that never does.

use super::Names;
use super::head::walk_head;
use super::heredoc::strip_heredocs;
use super::patterns::{has_pattern_flag, is_assignment, is_redirect, operands};
use super::quoting::{unquote, words};
use super::text::{from, py_space, py_split_count, py_strip, sub};

/// Every substring of the RAW text that could name a file.
///
/// Deliberately generous: it runs over raw text, so an operand inside quotes,
/// after a `<` redirect, or inside `$(...)` is found. Precision is the
/// protected-path matcher's job, not this one's.
pub fn candidate_operands(text: &str) -> Vec<&str> {
    operands(text)
}

/// Candidate filenames a statement touches, with quoted spans judged by role.
///
/// A quoted span is DATA everywhere except as the argument of a program whose
/// argument is a program:
///
/// ```text
/// cat "$HOME/.aws/credentials"   quoted, one word                      an operand
/// git commit -m "fix .env load"  quoted, a sentence                    a mention
/// bash -c "cat .env"             quoted, a sentence, head executes it  an operand
/// echo .env                      unquoted                              an operand
/// ```
///
/// Quote splicing (`.en''v`) is recovered by collapsing the quotes out of a
/// word, but only when the result holds no whitespace, or every commit message
/// about a dotfile becomes a block. A flag-attached operand (`dd if=.env`) is
/// split at its `=` only AFTER the head word: before it, `X=.env docker compose
/// up` is an assignment for a program that has every right to read it.
pub fn file_operands(stmt: &str, head: &str, interpreters: &dyn Names) -> Vec<String> {
    file_operands_spanned(stmt, head, interpreters)
        .into_iter()
        .map(|(cand, _)| cand)
        .collect()
}

/// [`file_operands`], each candidate paired with the byte offset of the WORD
/// it was carved from, in `stmt` coordinates (heredoc bodies are blanked
/// in place, so they align with [`positional_span`]).
///
/// The offset is provenance: the first positional of a pattern tool is a
/// regex, never a path, and neither is any fragment carved out of it, which a
/// comparison of candidate strings cannot express (`grep .env .env` reads the
/// second and not the first).
pub fn file_operands_spanned(
    stmt: &str,
    head: &str,
    interpreters: &dyn Names,
) -> Vec<(String, usize)> {
    if stmt.is_empty() {
        return Vec::new();
    }
    let body = strip_heredocs(stmt);
    let executes = interpreters.has(head);
    let mut out = Vec::new();
    let mut push = |text: &str, start: usize| {
        out.extend(operands(text).into_iter().map(|c| (c.to_owned(), start)));
    };
    let mut past_head = false;
    for (start, end) in words(&body) {
        let tok = sub(&body, start, end);
        let quoted = tok.contains(['\'', '"']);
        let collapsed = tok.replace(['\'', '"'], "");
        if quoted {
            let inner = tok.replace(['\'', '"'], " ");
            if executes || py_split_count(&inner) == 1 {
                push(&inner, start);
            }
            if !collapsed.is_empty() && !collapsed.chars().any(py_space) {
                push(&collapsed, start);
            }
        } else {
            push(tok, start);
        }
        if past_head && collapsed.contains('=') && !collapsed.contains("==") {
            // `==` is a COMPARISON, never a flag assignment: splitting there
            // turned the jq filter `.name=="staging.env"` into an operand.
            let after = collapsed
                .rfind('=')
                .map_or("", |eq| from(&collapsed, eq + 1));
            push(after, start);
        }
        if !past_head && !is_redirect(tok) && !is_assignment(tok) && !tok.starts_with('-') {
            past_head = true;
        }
    }
    out
}

/// The first non-flag word after the head, or "" when there is none.
///
/// For a tool whose first argument is a PATTERN (`grep`, `sed`, `awk`, `jq`)
/// this is the regex, the script or the filter: the one operand that is never
/// a path. "" also when a flag supplies the pattern instead; both mean "skip
/// nothing", the safe default.
pub fn first_positional(stmt: &str) -> String {
    positional_span(stmt, 0)
        .map(|(word, _)| word)
        .unwrap_or_default()
}

/// The `index`-th non-flag word after the head, unquoted, with the byte offset
/// of its word in `stmt`.
///
/// `None` when a flag supplied the pattern, when there is no such positional,
/// or when the statement has no head: all of which mean "skip nothing".
/// `index` exists for a head whose first positional is a SUBCOMMAND: `git grep
/// -nE "<re>"` puts the pattern one place further along.
pub fn positional_span(stmt: &str, index: usize) -> Option<(String, usize)> {
    if stmt.is_empty() {
        return None;
    }
    let body = strip_heredocs(stmt);
    let end = walk_head(&body).head?.end;
    let tail = from(&body, end);
    let rest = py_strip(tail);
    if rest.is_empty() || has_pattern_flag(rest) {
        return None;
    }
    let offset = end + (tail.len() - tail.trim_start_matches(py_space).len());
    let mut seen = 0;
    for (start, stop) in words(rest) {
        let tok = sub(rest, start, stop);
        if tok.starts_with('-') || is_assignment(tok) || is_redirect(tok) {
            continue;
        }
        if seen == index {
            return Some((unquote(tok).to_owned(), offset + start));
        }
        seen += 1;
    }
    None
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "operands_tests.rs"]
mod tests;
