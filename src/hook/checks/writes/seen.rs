//! KL-SEEN: a credential-shaped value in what a tool just returned.
//!
//! The port of `literal_write.run_post`, the one check on `PostToolUse`. A
//! detector, never a censor: a hook at this point cannot redact a tool result,
//! so it tells the reader, in the same turn, that the value is now in the
//! transcript and what to do about that. A name-keyed match says nothing about
//! the value and gets the softer message.

use serde_json::Value;

use super::super::{detail, prefix};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::fingerprint;
use crate::hook::pyos::Raised;
use crate::hook::verdict::Opinion;

/// The check's id, which every message opens with.
pub const CHECK: &str = "KL-SEEN";

/// How much output is read, in characters.
const READ: usize = 200_000;

/// The keys a tool's output has shipped under, in the order they are read.
const KEYS: [&str; 6] = ["stdout", "stderr", "output", "content", "result", "text"];

/// `_flatten(response)`: tool output as text, whatever shape it arrived in.
fn flatten(response: &Value) -> String {
    match response {
        Value::String(text) => prefix(text, READ),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(flatten).collect();
            prefix(&parts.join("\n"), READ)
        }
        Value::Object(object) => {
            let parts: Vec<String> = KEYS
                .iter()
                .filter_map(|key| object.get(*key))
                .filter(|v| matches!(v, Value::String(_) | Value::Array(_) | Value::Object(_)))
                .map(flatten)
                .filter(|part| !part.is_empty())
                .collect();
            prefix(&parts.join("\n"), READ)
        }
        _ => String::new(),
    }
}

/// KL-SEEN's verdict on one call.
///
/// # Errors
///
/// Never: nothing it calls raises in Python.
pub fn run(call: &Call, _cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PostToolUse {
        return Ok(None);
    }
    let text = flatten(&call.response);
    if text.is_empty() {
        return Ok(None);
    }
    let findings = fingerprint::scan(&text, 8);
    if findings.is_empty() {
        return Ok(None);
    }
    let mut shapes: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    shapes.sort_unstable();
    shapes.dedup();
    let listed = shapes.join(", ");
    let detail = detail(vec![(
        "shapes",
        Value::Array(shapes.iter().map(|s| Value::from(*s)).collect()),
    )]);
    let count = findings.len();
    let message = if findings.iter().any(|f| fingerprint::may_substitute(f.kind)) {
        format!(
            "[{CHECK}] The output just returned contains {count} credential-shaped value(s) \
             ({listed}). That text is now in this transcript and cannot be removed from \
             it — a hook at this point can report the fact and nothing else. Do \
             not copy the value into a file, a command, or a message. If the \
             credential is real, treat it as exposed and rotate it. To use a \
             secret without it passing through here: \
             `keyless run -s <NAME> -- <your command>`."
        )
    } else {
        format!(
            "[{CHECK}] {count} value(s) in the output just returned sit behind a field NAME that \
             reads like a credential ({listed}). The match came from the name on the left \
             of the assignment, so it says nothing about the value on the right.\n\n\
             If it is a URL, a variable name, a fixture or a public identifier, \
             nothing needs doing. If it IS a credential, it is now in this transcript: \
             do not copy it into a file, a command or a message, and tell the person \
             running this session. To use a secret without it passing through here: \
             `keyless run -s <NAME> -- <your command>`."
        )
    };
    Ok(Some(Opinion::Warn { message, detail }))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "seen_tests.rs"]
mod tests;
