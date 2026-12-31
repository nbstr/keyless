//! An option's value that is a PATTERN or a MESSAGE, and never a path.
//!
//! The operand walk carves candidates out of every word, which is right for a
//! program nobody has read. For four programs the grammar says more:
//!
//! ```text
//! grep --regexp=RE  -e RE           a pattern. grep opens no file it names
//! grep --exclude=GLOB               files grep is told NOT to read
//! git log --grep=RE --author=RE     a filter on commits
//! git commit -m TEXT, gh … --title  prose
//! ```
//!
//! A pattern or an exclusion loses only its filesystem EXPANSION: `--exclude=
//! '.*'` matched `.npmrc` in the working directory and was refused as a read of
//! it. Its literal match stays, so `--regexp=.npmrc` is refused: a word
//! mis-read as a pattern then costs a refusal and never a credential.
//!
//! A message loses both, because the whole of it is printed text to the program
//! that takes it and no program here opens a file it names. A `$( … )` inside
//! one still runs, and is judged as the command it is.
//!
//! An unquoted glob is the shell's before it is anybody's. Standing alone after
//! its option (`--regexp .*rc`) it expands to every match, the first becomes
//! the pattern and the rest are FILES, so it keeps its expansion. Glued to the
//! option the shell matches the whole word `--regexp=.*rc`, which names no
//! file. This is `hooks/keyless_hooks/optionvalues.py`.

use std::collections::HashMap;

use crate::hook::shell::text::sub;
use crate::hook::shell::{rest_after_head, shell_globs, strip_heredocs, tokens, words};

/// What an option's value is to the program that takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Pattern,
    Message,
}

/// The long options, the short option letters that take such a value, and the
/// other short letters that take a value, which end a cluster.
struct Table {
    longs: &'static [&'static str],
    shorts: &'static str,
    others: &'static str,
}

const GREP: Table = Table {
    longs: &["--regexp", "--exclude", "--exclude-dir"],
    shorts: "e",
    others: "fmABCdD",
};
const RG: Table = Table {
    longs: &["--regexp"],
    shorts: "e",
    others: "fgmABCEtTjMr",
};
const GIT_FILTER: Table = Table {
    longs: &["--grep", "--author", "--committer", "--grep-reflog"],
    shorts: "GS",
    others: "nLO",
};
const GIT_MESSAGE: Table = Table {
    longs: &["--message"],
    shorts: "m",
    others: "FCctS",
};
const GH_MESSAGE: Table = Table {
    longs: &[
        "--title",
        "--body",
        "--notes",
        "--subject",
        "--comment",
        "--description",
    ],
    shorts: "tb",
    others: "FRBHaflmprq",
};

const GREPS: &[&str] = &["grep", "egrep", "fgrep"];
const MESSAGE_SUBCOMMANDS: &[&str] = &["commit", "tag", "merge", "notes", "stash"];

/// ripgrep's `-g '!GLOB'` excludes; without the `!` it selects files to read.
const RG_GLOB: &[&str] = &["-g", "--glob", "--iglob"];

/// git's own options that take the next word, ahead of the subcommand.
const GIT_VALUED: &[&str] = &["-C", "-c", "--git-dir", "--work-tree", "--namespace"];

fn table(stmt: &str, head: &str) -> Option<(&'static Table, Role)> {
    if GREPS.contains(&head) {
        return Some((&GREP, Role::Pattern));
    }
    match head {
        "rg" => Some((&RG, Role::Pattern)),
        "gh" => Some((&GH_MESSAGE, Role::Message)),
        "git" => {
            let sub = git_subcommand(stmt);
            Some(if sub == "grep" {
                (&GREP, Role::Pattern)
            } else if MESSAGE_SUBCOMMANDS.contains(&sub.as_str()) {
                (&GIT_MESSAGE, Role::Message)
            } else {
                (&GIT_FILTER, Role::Pattern)
            })
        }
        _ => None,
    }
}

fn git_subcommand(stmt: &str) -> String {
    let mut skip = false;
    for tok in tokens(rest_after_head(stmt)) {
        if skip {
            skip = false;
        } else if tok.starts_with('-') {
            skip = GIT_VALUED.contains(&tok);
        } else {
            return tok.to_owned();
        }
    }
    String::new()
}

/// `option_value_roles`: `{word offset: role}` for each word of `stmt` that
/// is, or carries, such a value. Offsets are `file_operands_spanned`'s.
pub fn option_value_roles(stmt: &str, head: &str) -> HashMap<usize, Role> {
    let mut out = HashMap::new();
    let Some((t, role)) = table(stmt, head) else {
        return out;
    };
    let body = strip_heredocs(stmt);
    let mut pending = false;
    let mut glob_pending = false;
    for (a, b) in words(&body) {
        let tok = sub(&body, a, b);
        if pending || glob_pending {
            if !shell_globs(tok) && (pending || excludes(tok)) {
                out.insert(a, role);
            }
            pending = false;
            glob_pending = false;
            continue;
        }
        if tok == "--" {
            break;
        }
        let (name, value) = match tok.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (tok, None),
        };
        if head == "rg" && RG_GLOB.contains(&name) {
            match value {
                None => glob_pending = true,
                Some(value) if excludes(value) => {
                    out.insert(a, role);
                }
                Some(_) => {}
            }
            continue;
        }
        if tok.starts_with("--") {
            if t.longs.contains(&name) {
                if value.is_some() {
                    out.insert(a, role);
                } else {
                    pending = true;
                }
            }
            continue;
        }
        if tok.starts_with('-') {
            let letters: Vec<char> = tok.chars().skip(1).collect();
            for (k, &letter) in letters.iter().enumerate() {
                if t.shorts.contains(letter) {
                    if k + 1 == letters.len() {
                        pending = true;
                    } else {
                        out.insert(a, role);
                    }
                    break;
                }
                if t.others.contains(letter) || !letter.is_alphabetic() {
                    break;
                }
            }
        }
    }
    out
}

/// `_excludes`: a ripgrep glob that leaves files out.
fn excludes(value: &str) -> bool {
    value.trim_start_matches(['\'', '"']).starts_with('!')
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "option_roles_tests.rs"]
mod tests;
