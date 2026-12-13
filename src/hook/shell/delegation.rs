//! Programs a statement hands its own matches to: `find -exec` and its kin.

use super::head::head_readings;
use super::quoting::words;
use super::text::{from, sub};

/// Operands that introduce a PROGRAM inside a statement whose own head reads
/// nothing: the words after each are a command `find` runs on every match.
const DELEGATING_OPERANDS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];

/// Every program a statement hands its own matches to, in order, each once.
///
/// `find -name .netrc` prints a PATH and never opens the file;
/// `find -name .env -exec cat {} \;` opens every one of them. EVERY operand
/// counts, not the first: `-exec ls {} \; -exec cat {} \;` runs both, and
/// stopping at `ls` cleared the statement on a non-reader. The program is found
/// by the shared head walk, so `-exec /bin/cat` and `-exec sudo -u x cat` both
/// answer `cat`, and an ambiguous wrapper option yields every candidate.
pub fn delegated_heads(stmt: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if !stmt.contains("-exec") && !stmt.contains("-ok") {
        return out;
    }
    for (start, end) in words(stmt) {
        if !DELEGATING_OPERANDS.contains(&sub(stmt, start, end)) {
            continue;
        }
        for reading in head_readings(from(stmt, end)) {
            if let Some(head) = reading.head
                && !out.contains(&head.name)
            {
                out.push(head.name);
            }
        }
    }
    out
}

/// The first program [`delegated_heads`] names, or "".
pub fn delegated_head(stmt: &str) -> String {
    delegated_heads(stmt).into_iter().next().unwrap_or_default()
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
