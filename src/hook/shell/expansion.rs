//! Literals a command assigns before it uses them: `F=.env; cat $F` is the same
//! act as `cat .env`.

use std::collections::HashMap;

use super::lookarounds::var_ref_spans;
use super::patterns::simple_assign;
use super::quoting::{unquote, words};
use super::statement::statement_spans;
use super::text::sub;

/// The limit the Python engine's `expand_local_assignments` defaults to.
pub const EXPAND_LIMIT: usize = 64;

/// An expansion stops substituting once it has added this many characters to
/// its input: `F='$F$F'; echo $F` doubles at every pass, and a hook that times
/// out lets the call through.
pub const MAX_GROWTH: usize = 1 << 16;

/// The command with variables substituted where an EARLIER statement of the
/// same command assigned them a literal, statements joined by newlines.
///
/// Only literal assignments are followed (no substitution, no other variable),
/// so this can resolve a path but never invent one, and at most `limit` names.
/// It feeds a scan that reads the raw command AS WELL, so a wrong expansion can
/// only add a refusal.
pub fn expand_local_assignments(cmd: &str, limit: usize) -> String {
    if cmd.is_empty() || !cmd.contains('$') {
        return cmd.to_owned();
    }
    let parts = expanded(cmd, Some(limit));
    parts
        .into_iter()
        .skip(1)
        .step_by(2)
        .collect::<Vec<_>>()
        .join("\n")
}

/// `cmd` with the same variables substituted IN PLACE, every separator and
/// delimiter kept, or `None` when it grew past [`MAX_GROWTH`] characters. A
/// `$( … )` stays the substitution it is, which one line per statement does not
/// keep.
pub fn expansion(cmd: &str) -> Option<String> {
    if cmd.is_empty() || !cmd.contains('$') {
        return Some(cmd.to_owned());
    }
    let out: String = expanded(cmd, None).concat();
    (out.chars().count() <= cmd.chars().count() + MAX_GROWTH).then_some(out)
}

/// `[between, statement, between, … statement, rest]`, the statements expanded.
/// At most `limit` names are followed, and substitution stops once it has added
/// [`MAX_GROWTH`] characters.
fn expanded(cmd: &str, limit: Option<usize>) -> Vec<String> {
    let mut env: HashMap<String, String> = HashMap::new();
    // Characters a substitution may still add; Python's counter, which may go
    // below zero once before substitution stops.
    let mut room = i64::try_from(MAX_GROWTH).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    let mut past = 0;
    for (a, b) in statement_spans(cmd) {
        if a < past {
            // Another reading of the statement just written out. Written again,
            // it would be a new line, and each expansion of the result longer.
            continue;
        }
        out.push(sub(cmd, past, a).to_owned());
        past = b;
        let stmt = sub(cmd, a, b);
        out.push(if env.is_empty() {
            stmt.to_owned()
        } else {
            substitute(stmt, &env, &mut room)
        });
        for (start, end) in words(stmt) {
            if let Some((name, value)) = simple_assign(sub(stmt, start, end))
                && limit.is_none_or(|limit| env.len() < limit)
            {
                env.insert(name.to_owned(), unquote(value).to_owned());
            }
        }
    }
    out.push(sub(cmd, past, cmd.len()).to_owned());
    out
}

/// `stmt` with each `$NAME` / `${NAME}` that `env` binds replaced, while `room`
/// is not spent.
fn substitute(stmt: &str, env: &HashMap<String, String>, room: &mut i64) -> String {
    let mut out = String::with_capacity(stmt.len());
    let mut at = 0;
    for (start, end, name) in var_ref_spans(stmt) {
        out.push_str(sub(stmt, at, start));
        match env.get(&name) {
            Some(found) if *room >= 0 => {
                *room -= i64::try_from(found.chars().count()).unwrap_or(i64::MAX);
                out.push_str(found);
            }
            _ => out.push_str(sub(stmt, start, end)),
        }
        at = end;
    }
    out.push_str(sub(stmt, at, stmt.len()));
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "expansion_tests.rs"]
mod tests;
