//! KL-ENV: the process environment is not printed in plaintext.
//!
//! `env` is the cheapest bypass there is. Nothing needs to be read, no vault
//! needs to answer, and every secret the user's shell profile exported is one
//! word away.
//!
//! This check is the pack's worked example of **rewrite over deny**, because the
//! question an agent asks with a bare `env` is almost always *which names are
//! set*, not *what are the values*, and that question can be answered in full:
//!
//! ```text
//! env                  ->  env | sed -E 's/=.*/=[keyless:redacted]/'
//! env | grep -i token  ->  env | sed -E 's/=.*/=[keyless:redacted]/' | grep -i token
//! ```
//!
//! The filter still filters, the names still print, the call is never refused,
//! and no value crosses the boundary. The rewrite is a span substitution on the
//! dump statement alone, so everything downstream of the pipe is untouched.
//!
//! A dump that REDIRECTS is a different act: `env > /tmp/e` and `env | base64`
//! are capture, not inspection, and a sed spliced after the verb would not even
//! be in the data path. Those are denied.
//!
//! An interpreter asked to print its whole environment object is
//! [`whole_env`]'s, and a single credential-named variable being printed is
//! [`named_var`]'s (KL-ENVVAR). This is `hooks/keyless_hooks/checks/env_dump.py`,
//! held to it by `tests/hook_parity.rs`.

mod code;
mod expression;
pub mod named_var;
mod nested;
pub mod whole_env;

use serde_json::{Map, Value};

use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::cwdwalk::start_of;
use crate::hook::event::Event;
use crate::hook::pyos::{Host, Raised};
use crate::hook::shell::patterns::is_redirect;
use crate::hook::shell::text::{from, py_space, py_strip, sub};
use crate::hook::shell::{delegated_spans, head_or_wrapper, option_values, statement_spans, words};
use crate::hook::verdict::Opinion;

pub const CHECK: &str = "KL-ENV";

/// The filter the rewrite splices after a dump: names kept, values masked.
pub(crate) const MASK: &str = "sed -E 's/=.*/=[keyless:redacted]/'";

/// The dump verbs, and what counts as "no arguments" for each.
///
/// `set` prints the whole environment plus every function only when bare;
/// `set -e` is the idiom every script starts with and must never fire.
fn dump_flags(verb: &str) -> Option<&'static [&'static str]> {
    match verb {
        "env" | "printenv" => Some(&["-0"]),
        "export" => Some(&["-p"]),
        "set" => Some(&[]),
        "declare" | "typeset" => Some(&["-x", "-p"]),
        _ => None,
    }
}

/// `env`'s options that stop it printing the environment: `-i`, `-` and
/// `--ignore-environment` empty it, `-S` hands it a command.
const ENV_SILENCERS: &[char] = &['i', 'S'];

/// Does `env`'s option `tok` leave a bare `env` a dump? Every option but the
/// silencers does: `-0`, `-v`, `-u NAME`, `-C DIR`, `-P PATH`.
fn env_keeps_dumping(tok: &str) -> bool {
    if tok == "-" || !tok.starts_with('-') {
        return false;
    }
    if let Some(long) = tok.strip_prefix("--") {
        let name = long.split('=').next().unwrap_or("");
        return !name.is_empty() && name != "ignore-environment" && name != "split-string";
    }
    for c in tok.chars().skip(1) {
        if ENV_SILENCERS.contains(&c) {
            return false;
        }
        if "uCP".contains(c) {
            // The rest of the cluster is this option's attached value.
            return true;
        }
    }
    true
}

/// How a dump statement is spelled: its verb, whether it is bare, and whether
/// it redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dump {
    verb: String,
    bare: bool,
    redirect: bool,
}

/// The dump a statement is, or `None` when its verb is not a dump verb.
///
/// `bare` is the whole discrimination. `set` bare prints the environment and
/// every function; `set -e` opens most shell scripts ever written. Reading the
/// argument rather than the verb is the difference between a gate and a tax.
///
/// The verb is [`head_or_wrapper`]'s: the absorbed head alone is wrong for a
/// bare `env`, whose whole point is that the wrapper IS the command, and the
/// raw first token is wrong the other way, because `sudo env printenv` runs
/// `printenv`.
fn classify(stmt: &str) -> Option<Dump> {
    let head = head_or_wrapper(stmt)?;
    let allowed = dump_flags(&head.name)?;
    let is_env = head.name == "env";
    // `env -u NAME` prints every variable but one. A word the wrapper grammar
    // consumed as an option's value is not an argument that changes the act.
    let values = if is_env {
        option_values(stmt)
    } else {
        std::collections::BTreeSet::new()
    };
    let mut bare = true;
    let mut redirect = false;
    let mut skip_next = false;
    for (start, end) in words(stmt) {
        if end <= head.end {
            continue;
        }
        let tok = sub(stmt, start, end);
        if skip_next {
            skip_next = false;
            continue;
        }
        if values.contains(&start) || (is_env && env_keeps_dumping(tok)) {
            continue;
        }
        if is_redirect(tok) {
            redirect = true;
            // `> file` is two tokens, `>file` is one. Only the two-token form
            // has a following operand to skip.
            if tok
                .trim_matches(|c: char| "<>&|0123456789".contains(c))
                .is_empty()
            {
                skip_next = true;
            }
            continue;
        }
        if allowed.contains(&tok) {
            continue;
        }
        bare = false;
    }
    Some(Dump {
        verb: head.name,
        bare,
        redirect,
    })
}

/// The KL-ENV check, as the registry runs it. It raises nothing: every path
/// through [`decide`] answers, or raises where Python's does.
///
/// # Errors
///
/// Where reading a script or walking its directories raises.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    decide(call, cfg, &Host::from_process())
}

/// The KL-ENV check's decision.
///
/// # Errors
///
/// Where reading a script or walking its directories raises.
pub fn decide(call: &Call, cfg: &Config, host: &Host) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.kind != ToolKind::Shell {
        return Ok(None);
    }
    let cmd = call.command.as_str();
    if py_strip(cmd).is_empty() {
        return Ok(None);
    }

    if let Some(denied) = whole_env::interpreter_dump(cmd, cfg, None) {
        return Ok(Some(denied));
    }
    let start = start_of(&call.cwd, host)?;
    if let Some(denied) = nested::nested_dump(call, cfg, &start, host)? {
        return Ok(Some(denied));
    }
    Ok(shell_dump(cmd))
}

/// The first bare dump statement of `cmd`: denied when it redirects or
/// another program runs it, rewritten to mask its values otherwise.
fn shell_dump(cmd: &str) -> Option<Opinion> {
    let spans = statement_spans(cmd);
    for (idx, &(start, end)) in spans.iter().enumerate() {
        let stmt = sub(cmd, start, end);
        let Some(dump) = classify(stmt) else {
            continue;
        };
        if !dump.bare {
            // `env FOO=1 cmd` and `set -e` land here: not a dump.
            continue;
        }
        if dump.redirect {
            let mut detail = Map::new();
            detail.insert("verb".into(), Value::String(dump.verb.clone()));
            detail.insert("shape".into(), Value::String("redirect".into()));
            return Some(Opinion::Deny {
                message: capture_message(&dump.verb, stmt),
                detail,
            });
        }
        if delegated(cmd, &spans, idx) {
            // `find . -exec env \;`: the mask spliced after `env` would land
            // inside `find`'s own expression, ahead of its `\;`.
            let mut detail = Map::new();
            detail.insert("verb".into(), Value::String(dump.verb.clone()));
            detail.insert("shape".into(), Value::String("delegated".into()));
            return Some(Opinion::Deny {
                message: nested_message(&dump.verb),
                detail,
            });
        }
        let rewritten = format!(
            "{}{} | {MASK}{}",
            sub(cmd, 0, start),
            stmt.trim_end_matches(py_space),
            from(cmd, end)
        );
        let mut fields = Map::new();
        fields.insert("command".into(), Value::String(rewritten.clone()));
        return Some(Opinion::Rewrite {
            message: rewrite_message(&dump.verb, &rewritten),
            fields,
        });
    }
    None
}

/// Is statement `idx` a command another program of the call runs, the one
/// after a `find -exec`, rather than a statement of the shell's own?
fn delegated(cmd: &str, spans: &[(usize, usize)], idx: usize) -> bool {
    let Some(&(start, end)) = spans.get(idx) else {
        return false;
    };
    spans
        .iter()
        .take(idx)
        .any(|&(a, b)| a < start && end <= b && delegated_spans(cmd, a, b).contains(&(start, end)))
}

/// `_nested_message(verb, None)`: a dump inside this command, refused.
fn nested_message(verb: &str) -> String {
    nested::message(verb, None)
}

fn rewrite_message(verb: &str, rewritten: &str) -> String {
    format!(
        "[{CHECK}] `{verb}` prints every environment variable's value, and this session's \
         environment carries whatever the shell profile exported. The command was \
         rewritten to print the NAMES with values masked; the pipeline after it is \
         unchanged:\n\n    {rewritten}\n\n\
         If a value is needed, it does not have to be seen: \
         `keyless run -s <NAME> -- <your command>` puts it in the child process's \
         environment and nowhere else."
    )
}

fn capture_message(verb: &str, stmt: &str) -> String {
    let matched: String = py_strip(stmt).chars().take(100).collect();
    format!(
        "[{CHECK}] `{verb}` here redirects the whole environment into a file or another \
         program, which captures every value rather than inspecting the names. \
         Matched: `{matched}`. Refused.\n\n\
         To see what is set:\n    \
         {verb} | {MASK}\n\
         To use a value without printing it:\n    \
         keyless run -s <NAME> -- <the command you were going to run>\n\n\
         An operator can disable this pack for a session with \
         KEYLESS_HOOKS_DISABLE=1 in the settings file's `env` block."
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
