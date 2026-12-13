//! Which interpreters run SHELL, and which run a language of their own.
//!
//! The interpreter list answers one question: does this program execute an
//! argument it is handed. Reading what `python3` or `node` executes as a shell
//! command line turned the language's own words into statement heads: Python's
//! `pass` statement, a line of prose inside a string, and a script's `argv` were
//! each refused as a vault read. So this names the languages that are not shell,
//! and nothing else; a program missing from [`FOREIGN`] is treated as shell,
//! the direction that keeps scanning.
//!
//! debt: a foreign body or `-c` payload contributes no shell text except Perl,
//!       Ruby and PHP backticks, so a print verb handed to the language's own
//!       process API (`os.system("…")`, `execSync("…")`) is not seen by KL-VAULT
//!       or KL-RUNNER. Reading those bodies as shell did not see it either: the
//!       verb sits in a string argument the shell view blanks.
//!       Upgrade trigger: a replayed session or an adversarial row reaches a
//!       print verb through one of those calls. nbstr/keyless#89.

/// Interpreters whose code is a language of their own, with the short-option
/// LETTERS that hand them that code inline. A bundled flag counts (`perl -ne`,
/// `node -pe`, `python3 -Ic`), because each ends in the code flag.
pub const FOREIGN: &[(&str, &str)] = &[
    ("python", "c"),
    ("python2", "c"),
    ("python3", "c"),
    ("node", "ep"),
    ("bun", "ep"),
    ("deno", ""),
    ("perl", "eE"),
    ("ruby", "e"),
    ("php", "rRBE"),
    ("osascript", "e"),
];

/// Long options that carry inline code.
const LONG_CODE: &[&str] = &["--eval", "--print"];

/// The one SUBCOMMAND that takes code: `deno eval '<code>'`.
const CODE_SUBCOMMANDS: &[(&str, &[&str])] = &[("deno", &["eval"])];

/// Languages in which a back-quoted string RUNS a shell command. Python and
/// JavaScript have no such operator: a JS template literal is a string.
pub const BACKTICK_RUNS_SHELL: &[&str] = &["perl", "ruby", "php"];

fn letters(head: &str) -> Option<&'static str> {
    FOREIGN
        .iter()
        .find(|(name, _)| *name == head)
        .map(|(_, l)| *l)
}

/// True when `head` runs a language of its own.
pub fn is_foreign(head: &str) -> bool {
    letters(head).is_some()
}

/// True when this statement hands `head` CODE inline rather than a script.
///
/// `toks` are the statement's words, raw. Without an inline-code flag the first
/// positional is a SCRIPT PATH and every later word is that script's `argv`.
/// The scan is deliberately loose: a wrong yes costs one quoted argument read
/// as code, while a wrong no would hide `python3 -c "…"`. So any word that
/// looks like a code flag counts, wherever it sits, and so does a here-string.
pub fn runs_inline_code(head: &str, toks: &[&str]) -> bool {
    let Some(letters) = letters(head) else {
        // Not a foreign language: every quoted word stays a payload.
        return true;
    };
    let subs: &[&str] = CODE_SUBCOMMANDS
        .iter()
        .find(|(name, _)| *name == head)
        .map_or(&[], |(_, s)| s);
    toks.iter().any(|tok| {
        if tok.starts_with("<<<") || subs.contains(tok) {
            return true;
        }
        let word = tok.split('=').next().unwrap_or("");
        if LONG_CODE.contains(&word) {
            return true;
        }
        !letters.is_empty()
            && word.starts_with('-')
            && !word.starts_with("--")
            && word.chars().skip(1).any(|c| letters.contains(c))
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "languages_tests.rs"]
mod tests;
