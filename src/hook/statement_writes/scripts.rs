//! The option grammar `sed` and `awk` share: whether they edit in place, read
//! their script from a file, and which words are the script. `_script_spans`
//! and `script_operands` of `hooks/keyless_hooks/written_operands.py`.

use super::operands::{AWKS, toks};
use crate::hook::shell::{candidate_operands, unquote};

/// What the value of a short option is, for the grammar sed and awk share.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// The letter takes no value and IS in-place.
    Itself,
    Script,
    File,
    Inplace,
    Flag,
}

pub(super) fn sed_role(letter: char) -> Option<Role> {
    Some(match letter {
        'i' => Role::Itself,
        'e' => Role::Script,
        'f' => Role::File,
        'l' => Role::Flag,
        _ => return None,
    })
}

pub(super) fn awk_role(letter: char) -> Option<Role> {
    Some(match letter {
        'f' | 'E' => Role::File,
        'i' => Role::Inplace,
        'v' | 'F' => Role::Flag,
        _ => return None,
    })
}

/// What `_script_spans` reads off sed's or awk's options.
pub(super) struct Spans {
    pub inplace: bool,
    pub from_file: bool,
    /// Each script word, and its offset (`None` for Python's `-1`).
    pub scripts: Vec<(String, Option<usize>)>,
}

/// `_script_spans`, for the option grammar sed and awk share.
pub(super) fn script_spans(stmt: &str, roles: fn(char) -> Option<Role>) -> Spans {
    let toks = toks(stmt);
    let mut out = Spans {
        inplace: false,
        from_file: false,
        scripts: Vec::new(),
    };
    let mut explicit = false;
    let mut i = 0;
    while let Some(&(tok, start)) = toks.get(i) {
        i += 1;
        if tok == "--" {
            break;
        }
        if tok.starts_with("--") {
            let (word, eq, mut value) = match tok.split_once('=') {
                Some((w, v)) => (w, true, v.to_owned()),
                None => (tok, false, String::new()),
            };
            let mut start = start;
            if word == "--in-place" {
                out.inplace = true;
                continue;
            }
            if word == "--file" || word == "--exec" {
                out.from_file = true;
                explicit = true;
                continue;
            }
            if matches!(word, "--expression" | "--source" | "--include") {
                if !eq && let Some(&(next, at)) = toks.get(i) {
                    value = unquote(next).to_owned();
                    start = at;
                    i += 1;
                }
                if word == "--include" {
                    out.inplace = out.inplace || unquote(&value) == "inplace";
                } else {
                    explicit = true;
                    out.scripts.push((value, Some(start)));
                }
            }
            continue;
        }
        if !tok.starts_with('-') || tok == "-" {
            if !explicit && out.scripts.is_empty() {
                out.scripts.push((tok.to_owned(), Some(start)));
            }
            continue;
        }
        for (k, letter) in tok.char_indices().skip(1) {
            let Some(role) = roles(letter) else {
                continue;
            };
            if role == Role::Itself {
                out.inplace = true;
                break;
            }
            let tail = tok.get(k + letter.len_utf8()..).unwrap_or_default();
            let value = if !tail.is_empty() {
                (tail.to_owned(), Some(start))
            } else if let Some(&(next, at)) = toks.get(i) {
                i += 1;
                (next.to_owned(), Some(at))
            } else {
                (String::new(), None)
            };
            match role {
                Role::Script => {
                    explicit = true;
                    out.scripts.push(value);
                }
                Role::File => {
                    out.from_file = true;
                    explicit = true;
                }
                Role::Inplace => out.inplace = out.inplace || unquote(&value.0) == "inplace",
                Role::Itself | Role::Flag => {}
            }
            break;
        }
    }
    out
}

/// `script_operands`: (candidate, offset) for every string inside a sed or awk
/// SCRIPT word.
#[must_use]
pub(super) fn script_operands(stmt: &str, head: &str) -> Vec<(String, Option<usize>)> {
    let roles = if head == "sed" {
        sed_role
    } else if AWKS.contains(&head) {
        awk_role
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (tok, start) in script_spans(stmt, roles).scripts {
        let blanked = unquote(&tok).replace(['"', '\''], " ");
        out.extend(
            candidate_operands(&blanked)
                .into_iter()
                .map(|cand| (cand.to_owned(), start)),
        );
    }
    out
}
