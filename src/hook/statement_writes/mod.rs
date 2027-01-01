//! For one shell statement and one path it names: is the path WRITTEN?
//!
//! Both arms of KL-SWITCH, and KL-CONFIG, ask this of every operand of every
//! statement. The answer comes from the operator that writes, never from the
//! file merely being named:
//!
//! ```text
//! a redirect        `> f`, `>> f`, `&> f` — written, whatever the program;
//!                   onto a substitution, `> $(…)`, every file named is
//! an interpreter    written only when the PROGRAM writes it — see `programs`
//! a pure reader     `cat`, `jq`, `grep`, … (`READ_HEADS`, `is_reader`): read
//! a loop's words    `for n in …` whose variable only readers use (`loops`):
//!                   read
//! an operator head  `cp` sources, `dd if=`, `sed` without `-i`, … — read; see
//!                   `operands`
//! anything else     written: a program nobody has read is a writer
//! ```
//!
//! Which file is protected is the caller's question: every entry point that has
//! to recognise one takes `protected(path)`. This is
//! `hooks/keyless_hooks/statement_writes.py`, `written_operands.py` and
//! `output_operands.py`, where the reasoning is argued.

mod flatten;
mod loops;
mod namer;
mod operands;
mod outputs;
mod scripts;
mod statement;

pub use flatten::flatten_run_substitutions;
pub use namer::{spells_settings, writes_a_protected_file};
pub use statement::{Statement, statements_of};

use crate::hook::shell::languages::is_foreign;
use crate::hook::shell::text::sub;
use crate::hook::shell::{
    command_texts, delegated_head, expand_local_assignments, positional_span, tokens, unquote,
    words,
};

/// `READ_HEADS`: programs that cannot rewrite a file's content, only report on
/// it. CLOSED on purpose.
pub const READ_HEADS: &[&str] = &[
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "jq",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "wc",
    "diff",
    "cmp",
    "ls",
    "stat",
    "file",
    "bat",
    "test",
    "[",
    "[[",
    "md5",
    "shasum",
    "sha256sum",
    "echo",
    "printf",
];

/// `_GIT_READ_SUBCOMMANDS`.
const GIT_READ_SUBCOMMANDS: &[&str] = &[
    "add", "diff", "log", "show", "status", "blame", "ls-files", "commit", "grep",
];

/// `_REDIRECT_OUT.match(tok).end()`, `^\d*(?:>>|>\||&>>|&>|>)`: an output
/// redirect only. Python's `\d` is any Unicode decimal digit.
fn redirect_out_end(tok: &str) -> Option<usize> {
    let digits = tok
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || (!c.is_ascii() && is_unicode_digit(*c))))
        .map_or(tok.len(), |(i, _)| i);
    let rest = tok.get(digits..)?;
    ["&>>", ">>", ">|", "&>", ">"]
        .iter()
        .find(|op| rest.starts_with(*op))
        .map(|op| digits + op.len())
}

/// Python's `\d` on a `str`: a character of category Nd.
fn is_unicode_digit(c: char) -> bool {
    static DIGIT: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^\d$").ok());
    let mut buf = [0u8; 4];
    DIGIT
        .as_ref()
        .is_some_and(|re| re.is_match(c.encode_utf8(&mut buf)))
}

/// `redirect_targets`: every raw token this statement's output is redirected
/// onto.
#[must_use]
pub fn redirect_targets(stmt: &str) -> Vec<String> {
    if !stmt.contains('>') {
        return Vec::new();
    }
    let toks: Vec<&str> = words(stmt)
        .into_iter()
        .map(|(a, b)| sub(stmt, a, b))
        .collect();
    let mut out = Vec::new();
    for (i, tok) in toks.iter().enumerate() {
        let Some(end) = redirect_out_end(tok) else {
            continue;
        };
        let remainder = tok.get(end..).unwrap_or_default();
        if !remainder.is_empty() {
            out.push(unquote(remainder).to_owned());
        } else if let Some(next) = toks.get(i + 1) {
            out.push(unquote(next).to_owned());
        }
    }
    out
}

/// `is_reader`.
#[must_use]
pub fn is_reader(head: &str, stmt: &str) -> bool {
    if READ_HEADS.contains(&head) {
        return true;
    }
    if head == "find" {
        return !tokens(stmt).contains(&"-delete") && delegated_head(stmt).is_empty();
    }
    if head == "git" {
        let sub = positional_span(stmt, 0).map(|(s, _)| s).unwrap_or_default();
        return GIT_READ_SUBCOMMANDS.contains(&sub.as_str());
    }
    false
}

/// `views`: (text, raw) for every view of one Bash command a write is looked
/// for in — `base` (here-document bodies blanked), an assignment resolved,
/// substitution delimiters flattened, then every text the shell will RUN. `raw`
/// is the unblanked text an interpreter's here-document is read from.
#[must_use]
pub fn views(cmd: &str, base: &str, interpreters: &[&str]) -> Vec<(String, String)> {
    let shells: Vec<&str> = interpreters
        .iter()
        .copied()
        .filter(|h| !is_foreign(h))
        .collect();
    let mut out: Vec<(String, String)> = [
        base.to_owned(),
        expand_local_assignments(base, 64),
        flatten_run_substitutions(base, 0),
    ]
    .into_iter()
    .map(|view| (view, cmd.to_owned()))
    .collect();
    out.extend(
        command_texts(cmd, &shells)
            .into_iter()
            .map(|text| (text.clone(), text)),
    );
    let mut seen = std::collections::HashSet::new();
    out.retain(|(text, _)| seen.insert(text.clone()));
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "tests.rs"]
mod tests;
