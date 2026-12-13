//! Variables a command binds to a literal, PROVABLY, before a given offset.
//!
//! `P=/api/v1/…/proxy/loki/api/v1; kubectl get --raw "$P/labels"` reads Loki's
//! label list; refusing it because `$P` "could hold anything" is true of a
//! variable nobody in this text assigned and false of one assigned a literal
//! two statements earlier. This tells those apart.
//!
//! It is NOT `expand_local_assignments`, and the difference is the direction
//! each fails in: that one feeds a scan that also reads the raw text, so a
//! wrong expansion can only add a refusal. This one REMOVES a refusal, so a
//! wrong answer is a Secret read let through. It answers only when the shell's
//! own semantics leave no alternative, and returns nothing whenever:
//!
//! - any construct can rebind or scope a variable out of sight: a loop, a
//!   conditional, a function, a subshell or group, `eval`, `source`/`.`,
//!   `read`, `declare` and its kin;
//! - the name has more than one binding site, or occurs as a bare word anywhere
//!   except its one assignment;
//! - the assignment is not an unconditional statement of the current shell;
//! - the value is not a plain literal;
//! - an expansion carries an operator (`${P:-…}`, `${P#…}`).
//!
//! debt: a shell function or alias defined OUTSIDE this text, called between
//!       the assignment and the use, could reassign the name, and nothing in
//!       the text shows it. Ceiling: such a function rebinding a name to a
//!       Secret path between two statements of one command. Upgrade trigger: a
//!       transcript shows a Secret rendered by a `--raw` call whose path came
//!       through a resolved binding.

use std::collections::BTreeMap;

use super::assignment::assignment_split;
use super::head::head_of;
use super::heredoc::stripped;
use super::lookarounds::{has_bail_keyword, name_occurrences, replace_var_refs};
use super::patterns::{has_group, is_literal, is_name};
use super::quoting::{unquote, words};
use super::statement::statement_spans;
use super::text::{Chars, sub};

/// Heads that bind, scope or re-read a name, or run code this text cannot see.
const BAIL_HEADS: &[&str] = &[
    "eval",
    "source",
    ".",
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "declare",
    "typeset",
    "local",
    "readonly",
    "unset",
    "alias",
    "function",
    "for",
    "select",
    "case",
    "esac",
    "while",
    "until",
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "do",
    "done",
    "trap",
    "let",
    "vared",
    "zparseopts",
];

const MAX_NAMES: usize = 64;

/// A name bound to a literal: the value, and the byte offset just past the
/// statement that assigns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub value: String,
    pub end: usize,
}

/// The value a literal assignment stores, or `None` when it is not one.
fn plain_value(raw: &str) -> Option<&str> {
    let inner = unquote(raw);
    is_literal(inner).then_some(inner)
}

/// The separator before byte `start` of `view`, blanks skipped: "", one
/// character, or a doubled `&&` / `||`.
fn left_separator(view: &str, start: usize) -> String {
    let t = Chars::new(view);
    let mut j = t.index(start);
    while j > 0 && t.is_in(j - 1, " \t") {
        j -= 1;
    }
    let Some(c) = j.checked_sub(1).and_then(|k| t.at(k)) else {
        return String::new();
    };
    if "&|".contains(c) && j >= 2 && t.is(j - 2, c) {
        return format!("{c}{c}");
    }
    c.to_string()
}

/// The separator after byte `end` of `view`, blanks skipped.
fn right_separator(view: &str, end: usize) -> String {
    let t = Chars::new(view);
    let mut j = t.index(end);
    while j < t.len() && t.is_in(j, " \t") {
        j += 1;
    }
    let Some(c) = t.at(j) else {
        return String::new();
    };
    if "&|".contains(c) && t.is(j + 1, c) {
        return format!("{c}{c}");
    }
    c.to_string()
}

/// `[(name, literal value, name offset)]` when every word of `stmt` is an
/// assignment, optionally after `export`.
fn assignment_statement(stmt: &str) -> Option<Vec<(String, Option<String>, usize)>> {
    let mut spans = words(stmt);
    let &(a0, b0) = spans.first()?;
    let declared = sub(stmt, a0, b0) == "export";
    if declared {
        spans.remove(0);
        if spans.is_empty() {
            return None;
        }
    }
    let mut out = Vec::new();
    for (a, b) in spans {
        let tok = sub(stmt, a, b);
        let (name, value) = assignment_split(tok, declared)?;
        if !is_name(&name) {
            return None;
        }
        if !tok.starts_with(&format!("{name}=")) {
            // A name assembled from quotes after `export` is real, and is not
            // the spelling any use in this text would carry. Not provable.
            return None;
        }
        out.push((name, plain_value(value).map(str::to_owned), a));
    }
    Some(out)
}

/// Every name this text binds to a literal, provably. `text` is the view the
/// caller slices statements from, with substitutions already made opaque.
pub fn literal_bindings(text: &str) -> BTreeMap<String, Binding> {
    let none = BTreeMap::new();
    if text.is_empty() || !text.contains('=') {
        return none;
    }
    let view = stripped(text);
    // A parameter expansion's braces are not a group; every other bracket left
    // on the stripped view opens or closes something that can rebind a name.
    if has_group(&view) || has_bail_keyword(&view) {
        return none;
    }
    let mut sites: BTreeMap<String, Vec<(Option<String>, usize, usize)>> = BTreeMap::new();
    for (start, end) in statement_spans(text) {
        let stmt = sub(text, start, end);
        let Some(assigns) = assignment_statement(stmt) else {
            if BAIL_HEADS.contains(&head_of(stmt).as_str()) {
                return none;
            }
            continue;
        };
        let unconditional = matches!(left_separator(&view, start).as_str(), "" | ";" | "\n")
            && matches!(
                right_separator(&view, end).as_str(),
                "" | ";" | "\n" | "&&" | "||"
            );
        for (name, value, off) in assigns {
            sites.entry(name).or_default().push((
                value.filter(|_| unconditional),
                start + off,
                end,
            ));
        }
        if sites.len() > MAX_NAMES {
            return none;
        }
    }
    let mut out = BTreeMap::new();
    for (name, found) in sites {
        // Exactly one site, as Python checks; `only_reads_elsewhere` refuses a
        // second one too, since every binding site is a bare use of the name.
        if let [(Some(value), name_at, end)] = found.as_slice()
            && only_reads_elsewhere(text, &name, *name_at)
        {
            out.insert(
                name,
                Binding {
                    value: value.clone(),
                    end: *end,
                },
            );
        }
    }
    out
}

/// True when every occurrence of `name` in `text`, other than its assignment at
/// byte `name_at`, is a plain `$name` or `${name}` read.
pub fn only_reads_elsewhere(text: &str, name: &str, name_at: usize) -> bool {
    let bytes = text.as_bytes();
    name_occurrences(text, name).into_iter().all(|i| {
        if i == name_at {
            return true;
        }
        if i >= 1 && bytes.get(i - 1) == Some(&b'$') {
            return true;
        }
        i >= 2 && bytes.get(i - 2..i) == Some(b"${") && bytes.get(i + name.len()) == Some(&b'}')
    })
}

/// `text` with every `$name` / `${name}` replaced by its literal, for the names
/// whose assignment ends at or before byte `before`.
pub fn resolve(text: &str, bindings: &BTreeMap<String, Binding>, before: usize) -> String {
    let live: BTreeMap<&str, &str> = bindings
        .iter()
        .filter(|(_, b)| b.end <= before)
        .map(|(k, b)| (k.as_str(), b.value.as_str()))
        .collect();
    if live.is_empty() {
        return text.to_owned();
    }
    replace_var_refs(text, |key| live.get(key).map(|v| (*v).to_owned()))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "bindings_tests.rs"]
mod tests;
