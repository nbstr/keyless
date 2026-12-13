//! Text a statement hands to a program that runs it, and literals a command
//! assigns before it uses them.

use std::collections::HashMap;

use super::Names;
use super::head::{head_of, wrapper_command_strings};
use super::languages::runs_inline_code;
use super::patterns::{simple_assign, var_refs};
use super::quoting::{is_wholly_quoted, raw_words, unquote, words};
use super::statement::statements;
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
    let mut out = Vec::new();
    if cmd.is_empty() || depth == 0 {
        return out;
    }
    for stmt in statements(cmd) {
        for scripted in wrapper_command_strings(stmt) {
            if !py_strip(&scripted).is_empty() {
                let nested = interpreter_payloads(&scripted, interpreters, depth - 1);
                out.push(scripted);
                out.extend(nested);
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
        for (start, end) in words(stmt) {
            let tok = sub(stmt, start, end);
            if is_wholly_quoted(tok) {
                let inner = unquote(tok);
                if !py_strip(inner).is_empty() {
                    out.push(inner.to_owned());
                    out.extend(interpreter_payloads(inner, interpreters, depth - 1));
                }
            }
        }
    }
    out
}

/// The command with variables substituted where an EARLIER statement of the
/// same command assigned them a literal, statements joined by newlines.
///
/// `F=.env; cat $F` is the same act as `cat .env`. Only literal assignments
/// are followed (no substitution, no other variable), so this can resolve a
/// path but never invent one, and at most `limit` names. It feeds a scan that
/// reads the raw command AS WELL, so a wrong expansion can only add a refusal.
pub fn expand_local_assignments(cmd: &str, limit: usize) -> String {
    if cmd.is_empty() || !cmd.contains('$') {
        return cmd.to_owned();
    }
    let mut env: HashMap<String, String> = HashMap::new();
    let mut out: Vec<String> = Vec::new();
    for stmt in statements(cmd) {
        let mut text = stmt.to_owned();
        for (whole, key) in var_refs(stmt) {
            if let Some(value) = env.get(key) {
                text = text.replace(whole, value);
            }
        }
        out.push(text);
        for (start, end) in words(stmt) {
            if let Some((name, value)) = simple_assign(sub(stmt, start, end))
                && env.len() < limit
            {
                env.insert(name.to_owned(), unquote(value).to_owned());
            }
        }
    }
    out.join("\n")
}

/// The limit the Python engine's `expand_local_assignments` defaults to.
pub const EXPAND_LIMIT: usize = 64;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "payloads_tests.rs"]
mod tests;
