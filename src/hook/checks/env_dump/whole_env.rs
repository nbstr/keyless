//! KL-ENV inside an interpreter: the whole environment object printed,
//! serialised or sent.
//!
//! MATCHING A WHOLE-ENVIRONMENT EXPRESSION IS NOT THE ACT. Naming the
//! environment object is not reading it out loud: `env = dict(os.environ)`,
//! `env = os.environ.copy()` and `const env = { ...process.env }` are the
//! standard way a program builds an environment for a CHILD process, the very
//! thing `keyless run` does. The dangerous act is the environment being
//! PRINTED, SERIALISED or SENT, so the gate is aimed there: see
//! [`dump_position`].
//!
//! The expressions are [`super::expression`]'s and the reading of the code
//! around them is [`super::code`]'s.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::code::{copy_name, has_sink, names, segments};
use super::expression::expressions;
use super::nested::where_clause;
use super::{CHECK, MASK};
use crate::hook::config::Config;
use crate::hook::shell::text::sub;
use crate::hook::shell::{command_texts, head_or_wrapper, statements};
use crate::hook::verdict::Opinion;

/// The heads whose inline code is read for a whole-environment dump.
const INTERPRETER_HEADS: [&str; 11] = [
    "node",
    "deno",
    "bun",
    "python",
    "python2",
    "python3",
    "ruby",
    "perl",
    "php",
    "irb",
    "osascript",
];

/// The whole-environment expression that is actually DUMPED, or `None`.
///
/// Three questions per match, in order, and the order is the design:
///
/// 1. **Is a sink already open around it?** `print(dict(os.environ))`,
///    `json.dumps(os.environ)`, `console.log(process.env)`. Deny.
/// 2. **Is it the right-hand side of an assignment?** Then it is a COPY. Hold
///    the name and keep looking; a copy is not an act.
/// 3. **Anything else.** Deny. Only the enumerated *copy* shape is let through.
///
/// Then one hop of dataflow, and exactly one: a name that held a copy and later
/// turns up beside a sink in the same payload is a dump written in two
/// statements. `e = dict(os.environ); print(e)` is caught by this and by
/// nothing else. Two hops are out of reach: a hook sees one command string and
/// holds no model of interpreter state, and this gate guards against the
/// shortcut, not against an agent that has decided to exfiltrate.
fn dump_position(code: &str, lang: &str) -> Option<String> {
    let mut copies: Vec<(&str, usize, &str)> = Vec::new();
    for (seg_start, seg_end) in segments(code) {
        let seg = sub(code, seg_start, seg_end);
        for (start, end) in expressions(seg) {
            let expr = sub(seg, start, end);
            let before = sub(seg, 0, start);
            if has_sink(before, lang) {
                return Some(expr.to_owned());
            }
            match copy_name(before) {
                Some(name) => copies.push((name, seg_end, expr)),
                None => return Some(expr.to_owned()),
            }
        }
    }
    for (name, after, expr) in copies {
        for (seg_start, seg_end) in segments(code) {
            if seg_start < after {
                continue;
            }
            let seg = sub(code, seg_start, seg_end);
            if has_sink(seg, lang) && names(seg, name) {
                // The EXPRESSION, not the variable: the refusal has to name the
                // act the author will recognise, and `e` names nothing. No
                // backticks: the message already wraps this in a pair.
                return Some(format!("{expr}, held in {name}"));
            }
        }
    }
    None
}

/// A deny when an interpreter in any text the command runs (`command_texts`:
/// a substitution, a payload, a fed here-document, nested in each other)
/// dumps its whole environment.
///
/// Every view of the command, because an interpreter can be nested in a shell:
/// `bash -c 'python3 -c "import os; print(os.environ)"'` has the outer head
/// `bash`, which this gate does not read. `path` names the script file `cmd`
/// was read out of, for the refusal.
pub fn interpreter_dump(cmd: &str, cfg: &Config, path: Option<&str>) -> Option<Opinion> {
    let interpreters: Vec<&str> = cfg.interpreters.iter().filter_map(Value::as_str).collect();
    let mut seen = HashSet::new();
    for text in command_texts(cmd, &interpreters) {
        if text.is_empty() || !seen.insert(text.clone()) {
            continue;
        }
        for stmt in statements(&text) {
            let Some(head) = head_or_wrapper(stmt) else {
                continue;
            };
            if !INTERPRETER_HEADS.contains(&head.name.as_str()) {
                continue;
            }
            let Some(expr) = dump_position(stmt, &head.name) else {
                continue;
            };
            let mut detail = Map::new();
            detail.insert("verb".into(), Value::String(head.name.clone()));
            detail.insert("expr".into(), Value::String(expr.clone()));
            return Some(Opinion::Deny {
                message: message(&head.name, &expr, path),
                detail,
            });
        }
    }
    None
}

fn message(binary: &str, expr: &str, path: Option<&str>) -> String {
    let place = where_clause(path);
    format!(
        "[{CHECK}] `{binary}` {place}is being asked to print the whole environment object (`{expr}`), \
         which serialises every value including credentials. Refused.\n\n\
         For the names only:\n    \
         env | {MASK}\n\
         For one value, without printing it:\n    \
         keyless run -s <NAME> -- <the command you were going to run>\n\n\
         Reading a single key — `process.env.FOO`, `os.environ.get(\"FOO\")` — is \
         not blocked, and neither is COPYING the environment for a child process: \
         `env = dict(os.environ)`, `{{ ...process.env }}` and `ENV.to_h` all pass, \
         including when the copy is handed straight to `subprocess.run(..., \
         env=env)`. What is refused is the whole environment reaching something \
         that prints, serialises or sends it."
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "whole_env_tests.rs"]
mod tests;
