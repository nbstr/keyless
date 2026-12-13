//! Assignment words: `NAME=value`, in prefix position and after a builtin.

use super::patterns::{assign_prefix_end, is_assignment};
use super::text::{from, sub};

/// `(name, raw_value)` for a shell assignment word.
///
/// The value is returned EXACTLY as written, because the caller's whole
/// question is whether it is a literal. `declared` collapses quotes and
/// backslashes out of the NAME first: after `export`, `declare`, `local`,
/// `readonly` or a wrapper the word is an ARGUMENT, quote removal happens
/// before the builtin parses `NAME=value`, so `export FOO""_BAR=x` sets
/// `FOO_BAR`; in prefix position the same word is a command.
pub fn assignment_split(token: &str, declared: bool) -> Option<(String, &str)> {
    if token.is_empty() {
        return None;
    }
    if let Some(end) = assign_prefix_end(token) {
        return Some((sub(token, 0, end - 1).to_owned(), from(token, end)));
    }
    if !declared {
        return None;
    }
    let eq = token.find('=').filter(|&eq| eq > 0)?;
    let name: String = sub(token, 0, eq)
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    if !is_assignment(&format!("{name}=")) {
        return None;
    }
    Some((name, from(token, eq + 1)))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "assignment_tests.rs"]
mod tests;
