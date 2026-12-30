//! A vault binary's arguments read as structure: the subcommand path they
//! name, and whether they ask for documentation.

use crate::hook::shell::patterns::is_redirect;
use crate::hook::shell::text::sub;
use crate::hook::shell::words;

const HELP_FLAGS: &[&str] = &["--help", "-h", "-?", "help"];

/// `_unquote`: one pair of matching outer quotes removed.
fn unquote(tok: &str) -> &str {
    let b = tok.as_bytes();
    match (b.first(), b.last()) {
        (Some(&a), Some(&z)) if b.len() >= 2 && a == z && (a == b'\'' || a == b'"') => {
            sub(tok, 1, tok.len() - 1)
        }
        _ => tok,
    }
}

/// `_tokens`: the words of `rest`, unquoted.
fn unquoted_words(rest: &str) -> Vec<&str> {
    words(rest)
        .into_iter()
        .map(|(a, b)| unquote(sub(rest, a, b)))
        .collect()
}

/// `is_help`: true when these arguments ask for documentation.
///
/// `-h` is help for every binary in both tables: across the stores here it is
/// either help or an unrecognised flag, and the cost of being wrong is one
/// manual page printed instead of refused. A leading `help` word is help too.
pub fn is_help(rest: &str) -> bool {
    let toks = unquoted_words(rest);
    if toks.iter().any(|t| HELP_FLAGS.contains(t)) {
        return true;
    }
    toks.iter()
        .find(|t| !t.starts_with('-'))
        .is_some_and(|t| *t == "help")
}

/// `verb_path`: the leading flag-free subcommand path, space-joined.
///
/// A `--flag=value` is self-contained, so collection continues past it. A bare
/// `-f` may or may not consume the next word, so it ENDS the path, which fails
/// toward blocking on exactly the stores where the bare command is the leak.
/// A redirect ends it too.
pub fn verb_path(rest: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for tok in unquoted_words(rest) {
        if is_redirect(tok) {
            // `2>/dev/null`, `>out.txt`, `2>&1`: a redirect the shell removes
            // from the argv, never a subcommand. Read as one, it made the path
            // `variables 2>/dev/null`, which no end-anchored row matches.
            break;
        }
        if tok.starts_with('-') {
            if tok.contains('=') {
                continue;
            }
            break;
        }
        out.push(tok);
    }
    out.join(" ")
}
