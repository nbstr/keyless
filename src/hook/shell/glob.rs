//! Whether the SHELL pathname-expands a word, and which programs glob on their
//! own.
//!
//! A shell expands only the glob metacharacters `*`, `?` and `[` that stand
//! outside every quote and are not backslash-escaped: `'.*'`, `".*"` and `\.\*`
//! reach the program as the two characters `.*`. The quoted glob is still a
//! glob to a program that expands its OWN arguments (`find . -name '.e*' -exec
//! cat {} +` prints `.env`), and those programs are [`SELF_GLOBBING`].
//!
//! debt: `SELF_GLOBBING` is a fixed list. A program missing from it that globs
//!       its own argument AND prints the matches is read as receiving a literal
//!       string, so a quoted glob that does not ALSO match a protected pattern as
//!       text is not expanded for it. The literal match is unaffected.
//!       Ceiling: a self-globbing reader outside this list, handed a quoted glob
//!       that only filesystem expansion connects to a credential file.
//!       Upgrade trigger: a transcript scan finds credential content printed by
//!       such a call, or a program on this list is found to be missing.

use super::dollar_quotes::quoted_text;
use super::head::{head_of, rest_after_head, wrapper_command_strings};
use super::payloads::code_words;
use super::quoting::{tokens, unquote, words};
use super::shellword::shell_value;
use super::statement::statements;
use super::text::{Chars, py_strip, sub};
use super::wrappers::GRAMMAR;

/// Programs that interpret glob metacharacters in their own arguments and can
/// emit the content of what matched.
pub const SELF_GLOBBING: &[&str] = &[
    "find", "fd", "fdfind", "git", "rsync", "tar", "bsdtar", "zip", "unzip", "7z", "scp", "rg",
    "ag", "ack", "grep", "egrep", "fgrep", "rclone", "aws", "gsutil", "gcloud", "jj", "hg",
];

/// Shells that run their code argument HERE, in this working directory, so a
/// glob the outer shell protected with quotes may be expanded by the inner one:
/// `bash -c 'cat .e*'` prints `.env`. `eval` re-reads its arguments the same
/// way. `ssh`, `docker` and `kubectl` also run shell code, on a filesystem this
/// cwd says nothing about, so they are not here.
pub const LOCAL_SHELLS: &[&str] = &[
    "bash", "sh", "zsh", "dash", "ksh", "mksh", "fish", "csh", "tcsh", "eval",
];

/// `STRING_WRAPPERS`: does the wrapper `name` hand a local shell a command
/// STRING — `su -c`, `script -c`, `flock -c`, `env -S`, and `watch` and
/// `parallel`, which join their words? The string is shell code run
/// here, exactly as a `bash -c` payload is.
#[must_use]
pub fn is_string_wrapper(name: &str) -> bool {
    GRAMMAR.iter().any(|g| {
        g.wrapper == name
            && (g.args_are_string || !g.short.strings.is_empty() || !g.long.strings.is_empty())
    })
}

/// `may_hand_a_string`: a cheap test that only ever skips.
#[must_use]
pub fn may_hand_a_string(text: &str) -> bool {
    LOCAL_SHELLS.iter().any(|shell| text.contains(shell))
        || GRAMMAR
            .iter()
            .any(|g| is_string_wrapper(g.wrapper) && text.contains(g.wrapper))
}

/// Heads that run their argument somewhere this cwd does not describe. A glob
/// in their argument is expanded by this shell, and what it produces is a NAME
/// sent to another filesystem, not a file opened here. It is the WITHHOLDING
/// set, so a head missing from it is expanded as the shell expands it.
///
/// debt: `docker` is listed whole, so `docker run -v .e*:/x img`, a LOCAL file
///       mounted into the container, has its expansion withheld too. Its
///       literal spelling is not refused either, so the ceiling is the
///       pre-existing one. Upgrade trigger: `docker` gains a literal refusal
///       for a mount operand.
pub const REMOTE_FS: &[&str] = &["ssh", "docker", "kubectl"];

/// True when `head` is a local shell handed inline CODE, so its quoted words
/// are globbed by that shell. `eval` always is; the others only with a `-c`,
/// alone or bundled (`-lc`, `-ec`). Without one, a shell's quoted argument is a
/// script's `argv`: `bash pq.sh '.*'` hands the script two characters.
pub fn runs_local_shell_code(head: &str, toks: &[&str]) -> bool {
    if !LOCAL_SHELLS.contains(&head) {
        return false;
    }
    if head == "eval" {
        return true;
    }
    toks.iter().any(|tok| {
        tok.starts_with('-') && !tok.starts_with("--") && tok.chars().skip(1).any(|c| c == 'c')
    })
}

/// True when the shell would pathname-expand this word.
///
/// `$'…'` is ANSI-C quoting and expands nothing; it needs no case of its own,
/// because `$` globs nothing and the `'` after it opens the same quoted span.
/// Inside double quotes a backslash escapes; inside single quotes nothing does.
/// Unterminated quoting is read as quoted to the end, which is what the shell
/// would wait for.
pub fn shell_globs(tok: &str) -> bool {
    let t = Chars::new(tok);
    let n = t.len();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < n {
        let Some(c) = t.at(i) else { break };
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
                i += 1;
            }
            Some(_) => {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == '"' {
                    quote = None;
                }
                i += 1;
            }
            None => {
                if c == '\\' {
                    i += 2;
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    i += 1;
                } else if matches!(c, '*' | '?' | '[') {
                    return true;
                } else {
                    i += 1;
                }
            }
        }
    }
    false
}

/// True when a candidate carved out of `word` may be filesystem-expanded.
///
/// `heads` are every program the statement runs the word through, its own head
/// and any program it delegates to: `find … -exec cat` is judged by `cat` while
/// `find` is what expands the pattern. An EMPTY word means the caller could not
/// recover the token, and that answers true: an unknown is not evidence the
/// shell would leave it alone.
pub fn keeps_glob(word: &str, heads: &[&str]) -> bool {
    if word.is_empty() || shell_globs(word) {
        return true;
    }
    heads
        .iter()
        .any(|h| !h.is_empty() && SELF_GLOBBING.contains(h))
}

/// Python's `quoted_text(word) or unquote(word)`: the text of a word that is
/// one quoted string, else the word with one pair of enclosing quotes removed.
pub fn text_or_unquoted(word: &str) -> String {
    quoted_text(word)
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| unquote(word).to_owned())
}

/// Python's `shell_value(word) or word`: the word as the shell passes it, else
/// as written.
fn value_or_raw(word: &str) -> String {
    shell_value(word)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| word.to_owned())
}

/// The code a LOCAL shell is handed, as command text to scan on its own,
/// nested shells followed to `depth` levels.
///
/// A wrapper's command string (`script -c '<code>'`, `watch '<code>'`)
/// contributes `<code>`, as [`super::payloads::interpreter_payloads`] reads it.
///
/// `bash -c '<code>'` contributes `<code>`: every word that is one quoted
/// string, `$'…'` decoded. `eval <words>` contributes its words with one level
/// of quoting removed, which is what `eval` does before it runs them: `eval
/// 'cat .e*'` runs `cat .e*`.
/// A word the shell joins from quoted pieces is read joined as well
/// ([`code_words`]), and `eval`'s words joined the same way: `eval 'e''nv'`
/// runs `env`.
pub fn local_shell_payloads(cmd: &str, depth: usize) -> Vec<String> {
    let mut out = Vec::new();
    if cmd.is_empty() || depth == 0 {
        return out;
    }
    for stmt in statements(cmd) {
        for scripted in wrapper_command_strings(stmt) {
            if !py_strip(&scripted).is_empty() {
                let nested = local_shell_payloads(&scripted, depth - 1);
                out.push(scripted);
                out.extend(nested);
            }
        }
        let head = head_of(stmt);
        if !runs_local_shell_code(&head, &tokens(stmt)) {
            continue;
        }
        let found: Vec<String> = if head == "eval" {
            let rest = rest_after_head(stmt);
            let spans = words(rest);
            let inner = spans
                .iter()
                .map(|&(a, b)| text_or_unquoted(sub(rest, a, b)))
                .collect::<Vec<_>>()
                .join(" ");
            // `eval 'e''nv'` runs `env`: the words joined as the shell joins
            // them.
            let joined = spans
                .iter()
                .map(|&(a, b)| value_or_raw(sub(rest, a, b)))
                .collect::<Vec<_>>()
                .join(" ");
            let mut found = Vec::new();
            for text in [inner, joined] {
                if !py_strip(&text).is_empty() && !found.contains(&text) {
                    found.push(text);
                }
            }
            found
        } else {
            code_words(stmt, &words(stmt))
        };
        for inner in found {
            let nested = local_shell_payloads(&inner, depth - 1);
            out.push(inner);
            out.extend(nested);
        }
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "glob_tests.rs"]
mod tests;
