//! KL-ASSIGN: a credential literal typed into a shell assignment.
//!
//! The port of `hooks/keyless_hooks/checks/shell_assign.py`. Every verdict
//! comes from [`fingerprint`] on the VALUE of a word in assignment position,
//! with every expansion blanked first, so `export TOKEN="$TOKEN"` is silent and
//! `export FOO=<a live-looking key>` is refused whatever it is called. It
//! denies rather than rewrites: a command runs the instant the rewrite lands,
//! and a self-referencing `${NAME}` would run it with an empty credential.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::super::{detail, strings};
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::fingerprint::{self, Finding, MIN_DISTINCT, NAME_KEYED};
use crate::hook::pyos::Raised;
use crate::hook::shell::text::{py_space, py_strip};
use crate::hook::shell::{
    assignment_split, head_readings, interpreter_payloads, option_values, statements,
    strip_heredocs, words,
};
use crate::hook::verdict::Opinion;

/// The check's id, which every message opens with.
pub const CHECK: &str = "KL-ASSIGN";

/// Verbs after which every remaining word is a declaration.
const DECLARE: &[&str] = &["export", "declare", "typeset", "local", "readonly"];

/// How deep `interpreter_payloads` follows nested payloads: Python's default.
const PAYLOAD_DEPTH: usize = 2;

/// The plainest value `fingerprint` accepts, which the refusal shows.
const PLAINEST: &str = "zzzzzzzzzzzz";

/// `_REDIRECT`: a token that opens with a redirection operator.
static REDIRECT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\d*(?:>>|>&|>\||&>>|&>|>|<<<|<<|<&|<)").ok());

/// `_EXPANSION`: everything a shell would expand, terminated or not.
static EXPANSION: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\$\([^)]*\)?|`[^`]*`?|\$\{[^}]*\}?|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?!$-]").ok()
});

fn is_redirect(tok: &str) -> bool {
    tok.contains(['<', '>']) && REDIRECT.as_ref().is_some_and(|r| r.is_match(tok))
}

/// `assignments(stmt)`: every `NAME=value` word in an assignment position,
/// as `(name, raw value)`.
pub fn assignments(stmt: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let mut taken = std::collections::HashSet::new();
    let spans = words(stmt);
    let values = option_values(stmt);
    for reading in head_readings(stmt) {
        let head_start = reading.head.as_ref().map(|w| w.start);
        let decl = reading
            .head
            .as_ref()
            .is_some_and(|w| DECLARE.contains(&w.name.as_str()));
        let mut skip_next = false;
        for &(start, end) in &spans {
            let tok = stmt.get(start..end).unwrap_or_default();
            if skip_next {
                skip_next = false;
                continue;
            }
            if is_redirect(tok) {
                if tok
                    .trim_matches(|c| "<>&|0123456789".contains(c))
                    .is_empty()
                {
                    skip_next = true;
                }
                continue;
            }
            if values.contains(&start) || head_start == Some(start) {
                continue;
            }
            let past_head = head_start.is_some_and(|h| h < start);
            if past_head && !decl {
                break;
            }
            let wrapped = reading.wrapped_at.is_some_and(|w| w < start);
            if let Some(pair) = assignment_split(tok, past_head || wrapped)
                && taken.insert(start)
            {
                out.push(pair);
            }
        }
    }
    out
}

/// `literal_part(raw_value)`: the part of a value actually SPELLED, every
/// expansion blanked and every quote and backslash collapsed.
pub fn literal_part(raw: &str) -> String {
    let spelled = if raw.contains(['$', '`']) {
        EXPANSION
            .as_ref()
            .map_or_else(|| raw.to_owned(), |r| r.replace_all(raw, " ").into_owned())
    } else {
        raw.to_owned()
    };
    spelled.chars().filter(|c| !"'\"\\".contains(*c)).collect()
}

/// `credential_findings(name, raw_value)`: `fingerprint`'s verdict on one
/// assignment.
pub fn credential_findings(name: &str, raw: &str) -> Vec<Finding> {
    let literal = literal_part(raw);
    if py_strip(&literal).is_empty() {
        return Vec::new();
    }
    let found = fingerprint::scan(&format!("{name}={literal}"), 8);
    if found.is_empty() {
        // Re-delimited, so the name-keyed rule's quoted alternative reads the
        // value's extent; only on a miss, so it adds and never changes.
        return fingerprint::scan(&format!("{name}=\"{literal}\""), 8);
    }
    if py_strip(&literal).chars().any(py_space) {
        return found.into_iter().filter(|f| f.kind != NAME_KEYED).collect();
    }
    found
}

/// KL-ASSIGN's verdict on one call.
///
/// # Errors
///
/// Never: nothing it calls raises in Python.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.kind != ToolKind::Shell {
        return Ok(None);
    }
    let cmd = call.command.as_str();
    if cmd.is_empty() || !cmd.contains('=') {
        return Ok(None);
    }
    let interpreters = strings(&cfg.interpreters);
    // Mirrors `shell_assign.py`'s `strip_heredocs(cmd)`; `statements` already keeps bodies out.
    let mut texts = vec![strip_heredocs(cmd)];
    texts.extend(interpreter_payloads(cmd, &interpreters, PAYLOAD_DEPTH));

    let mut names: Vec<String> = Vec::new();
    let mut shapes: Vec<&'static str> = Vec::new();
    for text in &texts {
        for stmt in statements(text) {
            for (name, raw) in assignments(stmt) {
                for finding in credential_findings(&name, raw) {
                    if !names.contains(&name) {
                        names.push(name.clone());
                    }
                    if !shapes.contains(&finding.kind) {
                        shapes.push(finding.kind);
                    }
                }
            }
        }
    }
    if names.is_empty() {
        return Ok(None);
    }
    shapes.sort_unstable();
    let message = message(&names, &shapes);
    let vars: Vec<Value> = names.iter().take(8).cloned().map(Value::String).collect();
    let listed: Vec<Value> = shapes.iter().take(8).map(|s| Value::from(*s)).collect();
    Ok(Some(Opinion::Deny {
        message,
        detail: detail(vec![
            ("vars", Value::Array(vars)),
            ("shapes", Value::Array(listed)),
        ]),
    }))
}

/// The refusal: variable NAMES and shape labels, never a value. `shapes` is
/// sorted.
fn message(names: &[String], shapes: &[&str]) -> String {
    let var = names.first().map(String::as_str).unwrap_or_default();
    let shown = names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
    format!(
        "[{CHECK}] A credential-shaped literal is being assigned to a shell variable \
         ({shown}). Shape(s) matched: {shapes}. Refused.\n\n\
         Refusing does not un-print it: the value is already in this transcript, \
         and no hook can remove it from one. What it still prevents is the value \
         reaching the shell's history file, the process table, this command's \
         child process, and anything that command writes or sends. If the \
         credential is real, treat it as exposed and rotate it.\n\n\
         To USE it without spelling it:\n\n\
         \x20   keyless run -s {var} -- sh -c '<the command you were going to run>'\n\n\
         Keep the body inside `sh -c` and SINGLE-QUOTE it. Two spellings look \
         right and silently pass an EMPTY credential: `-- cmd \"${var}\"` is expanded \
         by the CALLING shell, where the name is unset, and `-- cmd '${var}'` arrives \
         as a literal because keyless does not expand its arguments. Only the \
         inner shell expands from the environment.\n\n\
         Inside it, let the command READ the variable rather than receive it: \
         `curl --variable %{var} --expand-header 'Authorization: Bearer {{{{{var}}}}}'`, \
         libpq's PG* variables, or `printf '%s' \"${var}\" | cmd --password-stdin`. \
         `cmd \"${var}\"` puts the value in that process's argv, which `ps` shows \
         to every process on the machine.\n\n\
         If this value IS a credential, the `keyless run` form above is the \
         remedy and nothing here replaces it; `keyless items` names what it can \
         resolve. If it is NOT one — a fixture, a public identifier, a test \
         vector — the discrimination is the value's own VARIETY, so give the \
         value less of it than a credential has: a literal built from fewer \
         than {MIN_DISTINCT} distinct characters is not credential-shaped here, and one \
         character repeated (`{PLAINEST}`) is the plainest spelling of that. It is not \
         a way around this refusal and cannot become one — a value shaped to \
         carry no information cannot carry a credential either. Nor does it \
         reach a VENDOR shape, where the prefix is proof of a credential on its \
         own and no amount of plainness clears it. An operator can disable this \
         pack for a session with KEYLESS_HOOKS_DISABLE=1 in the settings file's \
         `env` block.",
        shapes = shapes.join(", "),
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
#[path = "assign_tests.rs"]
mod tests;
