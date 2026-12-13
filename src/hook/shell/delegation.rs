//! Commands a statement hands to another program to run: `script -c` and
//! `find -exec`.

use super::head::is_wrapper;
use super::patterns::{is_assignment, is_script_command_flag, is_wrapper_arg};
use super::quoting::{unquote, words};
use super::text::{from, sub};

/// Operands that introduce a PROGRAM inside a statement whose own head reads
/// nothing: the word after each is a command `find` runs on every match.
const DELEGATING_OPERANDS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];

/// The command string a statement hands `script -c`, or "" for none.
pub fn script_command(stmt: &str) -> &str {
    let mut past_script = false;
    let mut take = false;
    for (start, end) in words(stmt) {
        let tok = sub(stmt, start, end);
        if take {
            return unquote(tok);
        }
        if !past_script {
            let unquoted = unquote(tok);
            let name = unquoted
                .rfind('/')
                .map_or(unquoted, |slash| from(unquoted, slash + 1));
            if name == "script" {
                past_script = true;
            } else if !(is_assignment(tok)
                || tok.starts_with('-')
                || is_wrapper(name)
                || is_wrapper_arg(name))
            {
                return "";
            }
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--command=") {
            return unquote(rest);
        }
        if is_script_command_flag(tok) {
            take = true;
        }
    }
    ""
}

/// The program a statement hands its own matches to (`find … -exec cat`), or
/// "". A leading path and a wrapper are absorbed, so `-exec /bin/cat` and
/// `-exec sudo cat` both answer `cat`.
pub fn delegated_head(stmt: &str) -> String {
    if !stmt.contains("-exec") && !stmt.contains("-ok") {
        return String::new();
    }
    let mut take = false;
    for (start, end) in words(stmt) {
        let tok = sub(stmt, start, end);
        if take {
            let unquoted = unquote(tok);
            let name = unquoted
                .rfind('/')
                .map_or(unquoted, |slash| from(unquoted, slash + 1));
            if name.is_empty() || is_wrapper(name) {
                continue;
            }
            return name.to_owned();
        }
        if DELEGATING_OPERANDS.contains(&tok) {
            take = true;
        }
    }
    String::new()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "delegation_tests.rs"]
mod tests;
