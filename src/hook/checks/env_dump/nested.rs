//! KL-ENV one layer in: `bash -c 'env'`, `echo "$(env)"`, or a statement of a
//! script file the call runs.
//!
//! Refused rather than rewritten. The mask is spliced into the command the tool
//! runs, and neither a quoted string nor a file on disk is that command. Only a
//! dump whose output reaches the transcript counts ([`crate::hook::printed`]):
//! `[ -n "$(env | grep X)" ]` and `X="$(env | …)"` show nothing.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use super::{CHECK, MASK, classify, whole_env};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::cwdwalk::Dirs;
use crate::hook::filetexts::printed_scripts;
use crate::hook::printed::printed_texts;
use crate::hook::pyos::{Host, Raised};
use crate::hook::shell::statements;
use crate::hook::vaultscan::Use;
use crate::hook::verdict::Opinion;

/// `_DUMP_NEEDLE`: what a text holding a dump must contain. It only ever
/// skips work.
static DUMP_NEEDLE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b(?:env|printenv|export|set|declare|typeset|environ|ENV|getenv)\b").ok()
});

/// The substrings every [`DUMP_NEEDLE`] match holds, which spare most calls
/// the pattern.
const DUMP_WORDS: &[&str] = &["env", "ENV", "export", "set", "declare", "typeset"];

/// `_DUMP_NEEDLE.search(text)`.
fn spells_a_dump(text: &str) -> bool {
    DUMP_WORDS.iter().any(|w| text.contains(w))
        && DUMP_NEEDLE.as_ref().is_some_and(|r| r.is_match(text))
}

/// `_nested_dump`: the deny for a dump nested in the call, or in a script it
/// runs, whose output reaches the transcript.
///
/// # Errors
///
/// Where reading a script or walking its directories raises.
pub fn nested_dump(
    call: &Call,
    cfg: &Config,
    start: &Dirs,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let cmd = call.command.as_str();
    // `$'\x65nv'` spells the word in escapes, so nothing here can skip it,
    // and `'e''nv'` spells it in quoted pieces the shell joins.
    let unquoted = cmd.replace(['"', '\''], "");
    if spells_a_dump(cmd) || spells_a_dump(&unquoted) || (cmd.contains("$'") && cmd.contains('\\'))
    {
        for item in printed_texts(cmd, start, host)?.iter().skip(1) {
            if let Some(hit) = judge_nested(&item.text, None) {
                return Ok(Some(hit));
            }
        }
    }
    for (script, printed) in
        printed_scripts(call, cfg, &|| DUMP_NEEDLE.clone(), start, Use::Reuse, host)?
    {
        for item in &printed {
            let hit = judge_nested(&item.text, Some(&script.path))
                .or_else(|| whole_env::interpreter_dump(&item.text, cfg, Some(&script.path)));
            if hit.is_some() {
                return Ok(hit);
            }
        }
    }
    Ok(None)
}

/// `_judge_nested`: the first bare dump of `text` that does not redirect.
fn judge_nested(text: &str, path: Option<&str>) -> Option<Opinion> {
    for stmt in statements(text) {
        let Some(dump) = classify(stmt) else {
            continue;
        };
        if dump.bare && !dump.redirect {
            let mut detail = Map::new();
            detail.insert("verb".into(), Value::String(dump.verb.clone()));
            let shape = if path.is_some() { "script" } else { "nested" };
            detail.insert("shape".into(), Value::String(shape.into()));
            return Some(Opinion::Deny {
                message: message(&dump.verb, path),
                detail,
            });
        }
    }
    None
}

/// `_where`: the clause naming the script a statement was read out of.
pub(super) fn where_clause(path: Option<&str>) -> String {
    path.map_or_else(String::new, |p| {
        format!("in the script {p}, which this call runs, ")
    })
}

pub(super) fn message(verb: &str, path: Option<&str>) -> String {
    let place = match path {
        Some(_) => where_clause(path),
        None => "inside this command ".to_owned(),
    };
    format!(
        "[{CHECK}] `{verb}` {place}prints every environment variable's value into this \
         transcript. Refused.\n\n\
         To see which names are set, mask the values where the dump is:\n    \
         {verb} | {MASK}\n\
         To use a value without printing it:\n    \
         keyless run -s <NAME> -- <the command you were going to run>\n\n\
         A dump that is captured in a variable, tested, or cut to its names is not \
         refused inside a script or a quoted command."
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "nested_tests.rs"]
mod tests;
