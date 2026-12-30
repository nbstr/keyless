//! Heads: the command a statement actually invokes, past every word that only
//! wraps it.
//!
//! The walk is the Python pack's `_head_walk`: each wrapper's options are read
//! by its grammar ([`super::wrappers`]), and wherever the grammar cannot decide
//! (an option it does not know, one that takes a value in one variant and none
//! in another, a positional that is not shaped like one) the OTHER reading is
//! walked too. `sudo --frobnicate x <verb>` yields both `x` and `<verb>` as
//! candidate heads, and every check judges both. That is the fail-closed
//! direction: a wrong extra candidate costs a refusal on a spelling nobody
//! types, a missing one is a bypass.

use std::collections::BTreeSet;

use super::glob::text_or_unquoted;
pub use super::head_walk::{CommandString, HeadWalk, Reading, Word, head_walk};
use super::quoting::tokens;
use super::text::{from, py_strip, sub};

pub use super::wrappers::is_wrapper;

/// A name and the byte offset just past the word it came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Head {
    pub name: String,
    pub end: usize,
}

/// What the primary reading found: the head, if any, and the last wrapper
/// absorbed on the way to it. A wrapper standing alone IS a command (`env`
/// dumps the environment, while `env FOO=1 cmd` runs `cmd`), and a caller that
/// needs to tell those apart cannot use the absorbed answer alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub head: Option<Head>,
    pub last_wrapper: Option<Head>,
}

/// The primary reading: assignment prefixes, wrapper words, wrapper options
/// and their values, wrapper positional arguments and redirections absorbed.
pub fn walk_head(stmt: &str) -> Walk {
    let reading = head_walk(stmt).readings.into_iter().next();
    let (head, last_wrapper) = match reading {
        Some(r) => (r.head, r.last_wrapper),
        None => (None, None),
    };
    Walk {
        head: head.map(|w| Head {
            name: w.name,
            end: w.end,
        }),
        last_wrapper,
    }
}

/// Every [`Reading`] of the statement's head, the primary one first; none for
/// a blank statement.
pub fn head_readings(stmt: &str) -> Vec<Reading> {
    if py_strip(stmt).is_empty() {
        return Vec::new();
    }
    head_walk(stmt).readings
}

/// Byte offsets of the words a wrapper consumes as an option's VALUE or as its
/// own positional, in any reading. `env -u NAME` prints the environment:
/// `NAME` is `-u`'s value, not an argument that makes the dump something else.
pub fn option_values(stmt: &str) -> BTreeSet<usize> {
    if py_strip(stmt).is_empty() {
        return BTreeSet::new();
    }
    head_walk(stmt).values
}

/// The command lines a statement hands a wrapper as a STRING: `script -c`,
/// `su -c`, `runuser -c`, `flock -c`, `env -S`, and `watch`'s joined words. Of
/// nested `watch`es the outermost joins the rest, and its string holds them.
pub fn wrapper_command_strings(stmt: &str) -> Vec<String> {
    if py_strip(stmt).is_empty() {
        return Vec::new();
    }
    let mut strings = head_walk(stmt).strings;
    strings.sort_by_key(|s| (s.start, s.end, s.joined));
    let mut whole = false;
    let mut out = Vec::new();
    for s in strings {
        if s.joined && whole {
            continue;
        }
        whole = whole || s.joined;
        let text = sub(stmt, s.start, s.end);
        out.push(if s.joined {
            tokens(text).join(" ")
        } else {
            text_or_unquoted(text)
        });
    }
    out
}

/// The command name a statement actually invokes, or "" when undecidable.
///
/// This is the PRIMARY reading; the others reach every check as statements of
/// their own (see [`super::statement::statement_spans`]). "" means "I could not
/// tell", never "it is safe".
pub fn head_of(stmt: &str) -> String {
    if py_strip(stmt).is_empty() {
        return String::new();
    }
    walk_head(stmt).head.map(|h| h.name).unwrap_or_default()
}

/// The head, where a lone wrapper counts as the command.
///
/// For a check whose subject IS a wrapper word (`env` printing the
/// environment) the absorbed head is the wrong answer, and so is the raw first
/// token, because `sudo env printenv` runs `printenv`. When ANY reading leaves
/// the wrapper standing alone, that is the answer: `env --frobnicate NAME`
/// either runs `NAME` or dumps the environment, and the check asking this is
/// the one that has to see the dump.
pub fn head_or_wrapper(stmt: &str) -> Option<Head> {
    if py_strip(stmt).is_empty() {
        return None;
    }
    let readings = head_walk(stmt).readings;
    if let Some(alone) = readings
        .iter()
        .filter(|r| r.head.is_none())
        .find_map(|r| r.last_wrapper.clone())
    {
        return Some(alone);
    }
    let primary = readings.into_iter().next()?;
    match primary.head {
        Some(w) => Some(Head {
            name: w.name,
            end: w.end,
        }),
        None => primary.last_wrapper,
    }
}

/// The statement text following its head word, wrappers and assignments gone,
/// flags and quotes kept.
pub fn rest_after_head(stmt: &str) -> &str {
    match walk_head(stmt).head {
        Some(head) => py_strip(from(stmt, head.end)),
        None => "",
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "head_tests.rs"]
mod tests;
