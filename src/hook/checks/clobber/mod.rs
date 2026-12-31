//! KL-CLOBBER: a shell command does not destroy a credential file.
//!
//! A forced link onto an existing protected REGULAR file, a removal of one by
//! `rm`, `unlink` or `shred` (`shred` through a symlink too), and a link that
//! points at its own path, whatever the flags (nbstr/keyless#164). A link
//! created where nothing exists passes. A `cd` is followed, and so is its
//! failure. This is `hooks/keyless_hooks/checks/clobber.py`, whose docstring
//! carries the incident and what stays out of reach.

mod ln;

use serde_json::Value;

use super::{detail, isfile, prefix};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::cwdwalk::cwds;
use crate::hook::event::Event;
use crate::hook::pyos::{Host, Raised, glob, isabs, to_path};
use crate::hook::secretpaths::{is_protected, resolve};
use crate::hook::shell::text::{py_strip, sub};
use crate::hook::shell::{
    command_texts, head_of, rest_after_head, statement_spans, unquote, words,
};
use crate::hook::verdict::Opinion;
use ln::{ln_args, ln_pairs, points_at_itself};

pub const CHECK: &str = "KL-CLOBBER";

const REMOVERS: &[&str] = &["rm", "unlink", "shred"];

/// The KL-CLOBBER check.
///
/// # Errors
///
/// Where a ported path function raises.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.tool != "Bash" {
        return Ok(None);
    }
    let cmd = call.command.as_str();
    if py_strip(cmd).is_empty() {
        return Ok(None);
    }
    // Every act this refuses is a statement headed `ln` or a remover, and a
    // head is spelled in the command once quotes and backslashes are gone,
    // unless a `$'…'` string decodes it.
    let flat = cmd.replace(['\'', '"', '\\'], "");
    if !cmd.contains("$'")
        && !["ln", "rm", "unlink", "shred"]
            .iter()
            .any(|h| flat.contains(h))
    {
        return Ok(None);
    }
    let host = Host::from_process();
    let start = vec![if !call.cwd.is_empty() && isabs(&call.cwd) {
        call.cwd.clone()
    } else {
        host.getcwd()?.to_owned()
    }];
    let interpreters: Vec<&str> = super::strings(&cfg.interpreters);
    for text in command_texts(cmd, &interpreters) {
        let spans = statement_spans(&text);
        let walk = cwds(&text, &start, &host)?;
        for (&(a, b), at) in spans.iter().zip(walk) {
            let stmt = sub(&text, a, b);
            let head = head_of(stmt);
            let found = if head == "ln" {
                judge_ln(stmt, &at, cfg, &host)?
            } else if REMOVERS.contains(&head.as_str()) {
                judge_removal(stmt, &head, &at, cfg, &host)?
            } else {
                continue;
            };
            if found.is_some() {
                return Ok(found);
            }
        }
    }
    Ok(None)
}

fn positionals(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_dashdash = false;
    for (a, b) in words(rest) {
        let tok = sub(rest, a, b);
        if after_dashdash {
            out.push(unquote(tok).to_owned());
        } else if tok == "--" {
            after_dashdash = true;
        } else if tok.starts_with('-') && tok != "-" {
            continue;
        } else {
            out.push(unquote(tok).to_owned());
        }
    }
    out
}

/// `_real_file`: an existing regular file, not a symlink.
fn real_file(path: &str) -> bool {
    isfile(path) && !to_path(path).is_some_and(|p| p.is_symlink())
}

fn protection(path: &str, cwd: &str, cfg: &Config, host: &Host) -> Result<Option<String>, Raised> {
    Ok(is_protected(path, cwd, &cfg.protected, &cfg.allowed, false, host)?.map(|p| p.pattern))
}

fn refusal(message: String, path: &str, pattern: &str, verb: &str) -> Opinion {
    Opinion::Deny {
        message,
        detail: detail(vec![
            ("path", Value::String(prefix(path, 160))),
            ("pattern", Value::String(pattern.to_owned())),
            ("verb", Value::String(verb.to_owned())),
        ]),
    }
}

fn judge_ln(
    stmt: &str,
    at: &[String],
    cfg: &Config,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let args = ln_args(rest_after_head(stmt));
    for cwd in at {
        for (src, dest) in ln_pairs(&args, cwd, host)? {
            if points_at_itself(&src, &dest, args.symbolic, cwd, host)? {
                return Ok(Some(Opinion::Deny {
                    message: self_message(&dest),
                    detail: detail(vec![
                        ("path", Value::String(prefix(&dest, 160))),
                        ("self", Value::Bool(true)),
                    ]),
                }));
            }
            if args.force
                && real_file(&dest)
                && let Some(pattern) = protection(&dest, cwd, cfg, host)?
            {
                return Ok(Some(refusal(
                    replace_message("ln", &dest, &pattern),
                    &dest,
                    &pattern,
                    "ln",
                )));
            }
        }
    }
    Ok(None)
}

fn judge_removal(
    stmt: &str,
    head: &str,
    at: &[String],
    cfg: &Config,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    for operand in positionals(rest_after_head(stmt)) {
        for cwd in at {
            for path in named(&operand, cwd, host)? {
                let doomed = if head == "shred" {
                    isfile(&path)
                } else {
                    real_file(&path)
                };
                if !doomed {
                    continue;
                }
                if let Some(pattern) = protection(&path, cwd, cfg, host)? {
                    return Ok(Some(refusal(
                        remove_message(head, &path, &pattern),
                        &path,
                        &pattern,
                        head,
                    )));
                }
            }
        }
    }
    Ok(None)
}

/// `_named`: the paths an operand names AS WRITTEN — never a symlink's target.
fn named(operand: &str, cwd: &str, host: &Host) -> Result<Vec<String>, Raised> {
    let Some(path) = resolve(operand, cwd, host)?.filter(|p| !p.is_empty()) else {
        return Ok(Vec::new());
    };
    if operand.contains(['*', '?', '[']) {
        let mut hits = glob(&path);
        hits.sort();
        return Ok(hits);
    }
    Ok(vec![path])
}

const SAFE_LINK: &str = "To hand a worktree the main checkout's file, link where nothing exists yet, \
and join the `cd` with `&&` so a failed `cd` stops the link instead of \
running it where the call started:\n\
\x20   cd <worktree> && ln -s <main checkout>/<file> <file>\n\
A link created where nothing exists is never refused.";

const PERSON: &str = "Replacing or deleting a credential file loses values that may exist nowhere \
else, so it is the decision of the person running this session, made at a \
terminal. If this path holds no real secret — a fixture, a template — \
add it to `allowed` in ~/.config/keyless/hooks.json and this refusal stops \
for it.";

fn replace_message(verb: &str, path: &str, pattern: &str) -> String {
    format!(
        "[{CHECK}] `{verb} -f` would replace {path}, which matched the protected pattern \
         `{pattern}` and is a real file, not a link. Its content would be gone, and nothing \
         keeps a copy. Refused.\n\n{SAFE_LINK}\n\n{PERSON}"
    )
}

fn remove_message(verb: &str, path: &str, pattern: &str) -> String {
    format!(
        "[{CHECK}] `{verb}` would destroy {path}, which matched the protected pattern \
         `{pattern}` and is a real file, not a link. Its content would be gone, and nothing \
         keeps a copy. Refused.\n\n{PERSON}"
    )
}

fn self_message(path: &str) -> String {
    format!(
        "[{CHECK}] This link would point at its own path, {path}. A link that resolves to \
         itself reads as nothing, and with `-f` it first destroys the file that is there, and \
         nothing keeps a copy: that is how a real credential file was lost. Refused.\n\n\
         {SAFE_LINK}"
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "tests.rs"]
mod tests;
