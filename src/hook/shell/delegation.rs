//! Programs a statement hands its own matches to: `find -exec` and its kin.
//!
//! `find . -exec op read x \;` runs `op read x` on every file it matched, and a
//! check that reads the statement's head sees `find`. By `find`'s grammar the
//! words after `-exec`, `-execdir`, `-ok` or `-okdir` are a command, up to the
//! `;` or the `{} +` that ends it. [`super::statement::statement_spans`] makes
//! each such range a statement of its own ([`delegated_spans`]), so every check
//! judges the command `find` runs as it judges one typed bare.
//!
//! `{}` stays inside the range: it is the operand `find` replaces with a path,
//! and a path the program is given is still an operand of the program. With no
//! terminator the command runs to the end of the statement, which `find`
//! refuses to run and which costs nothing to read. Every operand counts, so
//! `-exec ls {} \; -exec env \;` yields both commands, and an operand inside a
//! command already found yields the command it runs as well.

use super::head::head_readings;
use super::heredoc::strip_heredocs;
use super::quoting::words;
use super::text::{from, sub};

/// Operands that introduce a PROGRAM inside a statement whose own head reads
/// nothing. `find`'s four are the whole set: the words after each are a command
/// `find` runs on every match.
pub const DELEGATING_OPERANDS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];

/// A `;` by every quoting the shell hands `find` as the one character.
const SEMICOLONS: &[&str] = &["\\;", "';'", "\";\"", ";"];

/// `[(start, stop)]` word indexes of each delegated command: `toks[start..stop]`.
///
/// `toks` are the statement's words as written. The first word is never an
/// operand, so a statement that starts with an operand-shaped word hands
/// nothing on; a word in front of the head that is one (a wrapper's option
/// value) can only add a statement, which is the direction a reading may err
/// in.
pub fn delegated_ranges(toks: &[&str]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for k in 1..toks.len().saturating_sub(1) {
        if !toks.get(k).is_some_and(|t| DELEGATING_OPERANDS.contains(t)) {
            continue;
        }
        let stop = (k + 1..toks.len())
            .find(|&j| ends(toks, j))
            .unwrap_or(toks.len());
        if stop > k + 1 {
            out.push((k + 1, stop));
        }
    }
    out
}

/// Is word `j` the end of a delegated command? `find` reads `+` as one only
/// straight after `{}`.
fn ends(toks: &[&str], j: usize) -> bool {
    let Some(&tok) = toks.get(j) else {
        return false;
    };
    SEMICOLONS.contains(&tok)
        || (tok == "+" && j.checked_sub(1).and_then(|i| toks.get(i)) == Some(&"{}"))
}

/// Byte spans in `cmd` of each command a delegating operand of the statement
/// `cmd[start..end]` runs: [`delegated_ranges`] over its words.
pub fn delegated_spans(cmd: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let stmt = sub(cmd, start, end);
    // The prefilter is on the raw statement, a superset of its stripped view:
    // nearly no statement names an operand, and those pay no heredoc pass.
    if !stmt.contains("-exec") && !stmt.contains("-ok") {
        return Vec::new();
    }
    let text = strip_heredocs(stmt);
    if !text.contains("-exec") && !text.contains("-ok") {
        return Vec::new();
    }
    let spans = words(&text);
    let toks: Vec<&str> = spans.iter().map(|&(a, b)| sub(&text, a, b)).collect();
    delegated_ranges(&toks)
        .into_iter()
        .filter_map(|(a, b)| {
            let (first, _) = *spans.get(a)?;
            let (_, last) = *spans.get(b.checked_sub(1)?)?;
            Some((start + first, start + last))
        })
        .collect()
}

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
