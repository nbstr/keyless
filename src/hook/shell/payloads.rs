//! Text a statement hands to a program that runs it.

use super::Names;
use super::dollar_quotes::quoted_text;
use super::head::{head_of, wrapper_command_strings};
use super::languages::runs_inline_code;
use super::quoting::{raw_words, words};
use super::shellword::shell_value;
use super::statement::statement_spans;
use super::text::{py_strip, sub};

/// Quoted strings a statement hands to a program which EXECUTES them, nested
/// payloads followed to `depth` levels.
///
/// `bash -c "op read op://vault/item"` is an `op read`, and a check anchored on
/// the statement head sees only `bash`. Returning the inner text lets every
/// command-shaped check re-scan it as what it is. A wrapper handed its command
/// as a STRING (`script -c`, `su -c`, `flock -c`, `env -S`, `watch`) hands it
/// over the same way, whatever the statement's head is.
pub fn interpreter_payloads(cmd: &str, interpreters: &dyn Names, depth: usize) -> Vec<String> {
    interpreter_payloads_at(cmd, interpreters, depth)
        .into_iter()
        .map(|(_, text)| text)
        .collect()
}

/// `[(offset, text)]`: [`interpreter_payloads`], each with the byte offset in
/// `cmd` of the statement that hands the text on, which is where it runs.
pub fn interpreter_payloads_at(
    cmd: &str,
    interpreters: &dyn Names,
    depth: usize,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if cmd.is_empty() || depth == 0 {
        return out;
    }
    for (at, end) in statement_spans(cmd) {
        let stmt = sub(cmd, at, end);
        for scripted in wrapper_command_strings(stmt) {
            if !py_strip(&scripted).is_empty() {
                let nested = interpreter_payloads(&scripted, interpreters, depth - 1);
                out.push((at, scripted));
                out.extend(nested.into_iter().map(|t| (at, t)));
            }
        }
        let head = head_of(stmt);
        if !interpreters.has(&head) {
            continue;
        }
        if !runs_inline_code(&head, &raw_words(stmt)) {
            // `python3 find.py 'pass received'` hands the script an ARGUMENT.
            // Only a shell runs its arguments; see `languages`.
            continue;
        }
        for inner in code_words(stmt, &words(stmt)) {
            let nested = interpreter_payloads(&inner, interpreters, depth - 1);
            out.push((at, inner));
            out.extend(nested.into_iter().map(|t| (at, t)));
        }
    }
    out
}

/// The code each quoted word of `stmt` hands the program, `spans` its words.
///
/// A word that is one quoted string gives its inside as written. A word the
/// shell JOINS from quoted pieces gives the joined text too: `bash -c 'op
/// '"read x"` runs `op read x`, which neither piece spells, and `'o''p read x'`
/// is one string to a reader of its first and last characters with the inner
/// quotes still in it. Both readings are kept, the way an operand is read raw
/// and collapsed, because the joined one is a guess wherever [`shell_value`]
/// leaves a parameter as written.
pub fn code_words(stmt: &str, spans: &[(usize, usize)]) -> Vec<String> {
    let mut out = Vec::new();
    for &(start, end) in spans {
        let word = sub(stmt, start, end);
        let inner = quoted_text(word);
        if let Some(inner) = &inner
            && !py_strip(inner).is_empty()
        {
            out.push(inner.clone());
        }
        // A word with no quote is joined from nothing: the prefilter that
        // keeps this off every unquoted word of every statement.
        if !word.contains('\'') && !word.contains('"') {
            continue;
        }
        if let Some(joined) = shell_value(word)
            && inner.as_ref() != Some(&joined)
            && !py_strip(&joined).is_empty()
        {
            out.push(joined);
        }
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "payloads_tests.rs"]
mod tests;
