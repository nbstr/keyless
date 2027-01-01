//! KL-ENVVAR: a single credential-named variable being printed. Advisory.
//!
//! Advisory rather than blocking, deliberately: the trigger is a NAME shape, and
//! a name shape is a guess. `echo $SSH_KEY_PATH` is a path and would be blocked
//! by a gate built on this predicate. It ships as a nudge with its rows in the
//! decision log, and it earns promotion on that data or it does not get
//! promoted.

use serde_json::{Map, Value};

use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::Raised;
use crate::hook::shell::patterns::var_refs;
use crate::hook::shell::text::sub;
use crate::hook::shell::{head_or_wrapper, local_shell_payloads, statements, words};
use crate::hook::verdict::Opinion;

pub const CHECK: &str = "KL-ENVVAR";

/// The heads that print what they are given.
const PRINTERS: [&str; 7] = ["echo", "printf", "printenv", "cat", "tee", "pbcopy", "curl"];

/// True when `name` is spelled the way a credential's variable is.
///
/// An environment variable holding a credential is spelled in upper case, and
/// that is the discrimination the check rests on: several entries in the
/// secret-segment list are also ordinary lower-case words (`pat` is a pattern
/// variable in a session writing regular expressions, not a personal access
/// token). Requiring upper case fixes that whole class, including the next
/// English word somebody adds. The cost is a lower-case assignment of a genuine
/// credential, which loses one ADVISORY nudge and blocks nothing.
fn is_secret_name(name: &str, cfg: &Config) -> bool {
    if name != name.to_uppercase() {
        return false;
    }
    let lower = name.to_lowercase();
    let parts: Vec<&str> = lower
        .split(['_', '-'])
        .filter(|part| !part.is_empty())
        .collect();
    let segment = |part: &&str| {
        cfg.secret_segments
            .iter()
            .any(|entry| entry.as_str() == Some(part))
    };
    if parts.iter().any(segment) {
        return true;
    }
    cfg.secret_pairs
        .iter()
        .any(|(a, b)| parts.contains(a) && parts.contains(b))
}

/// The KL-ENVVAR check, as the registry runs it. It raises nothing: every path
/// through [`decide`] answers.
///
/// # Errors
///
/// None; the `Result` is the registry's signature.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(decide(call, cfg))
}

/// The KL-ENVVAR check's decision.
#[must_use]
pub fn decide(call: &Call, cfg: &Config) -> Option<Opinion> {
    if call.event != Event::PreToolUse || call.kind != ToolKind::Shell {
        return None;
    }
    let cmd = call.command.as_str();
    if cmd.is_empty() {
        return None;
    }

    // The call's own statements, and those of each shell string it runs:
    // `sh -c 'echo $NAME'` prints it as surely as the bare statement does.
    let mut texts = vec![cmd.to_owned()];
    if cmd.contains('$') || cmd.contains("printenv") {
        texts.extend(local_shell_payloads(cmd, 2));
    }
    for stmt in texts.iter().flat_map(|text| statements(text)) {
        let Some(head) = head_or_wrapper(stmt) else {
            continue;
        };
        if !PRINTERS.contains(&head.name.as_str()) {
            continue;
        }
        if head.name == "printenv" {
            // `printenv NAME` takes the name bare, with no `$`. Same act, and
            // the spelling with the sigil is the one everybody thinks of.
            for (start, end) in words(stmt) {
                if end <= head.end {
                    continue;
                }
                let tok = sub(stmt, start, end).trim_matches(['\'', '"']);
                if tok.starts_with('-') {
                    continue;
                }
                if is_secret_name(tok, cfg) {
                    return Some(warning(&head.name, tok));
                }
            }
        }
        for (_, name) in var_refs(stmt) {
            if is_secret_name(name, cfg) {
                return Some(warning(&head.name, name));
            }
        }
    }
    None
}

fn warning(printer: &str, name: &str) -> Opinion {
    let mut detail = Map::new();
    detail.insert("var".into(), Value::String(name.to_owned()));
    Opinion::Warn {
        message: format!(
            "[{CHECK}] `{printer}` is printing ${name}, whose name marks it as a credential. The \
             value lands in this transcript and in the scrollback. If the goal is to USE it \
             rather than to see it, `keyless run -s {name} -- <your command>` passes it to \
             the child process and leaves it out of the output. If ${name} is not actually \
             a secret — a path, an identifier, a flag — take no action and do not \
             mention this."
        ),
        detail,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "named_var_tests.rs"]
mod tests;
