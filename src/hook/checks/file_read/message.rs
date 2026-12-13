//! KL-FILE's refusal and the provenance clause beside it, byte for byte the
//! Python module's `_deny_text`, `_provenance` and `_statement_sentence`.

use super::super::{listed, note_or_unknown, remedy, strings};
use super::CHECK;
use crate::hook::config::Config;
use crate::hook::pyos::{Host, Raised};
use crate::hook::secretpaths::{Protection, match_sentence};

/// The refusal. `provenance` says HOW the match was reached and changes no
/// verdict.
///
/// # Errors
///
/// Where Python's raises: see [`remedy`].
pub fn deny_text(
    target: &str,
    pattern: &str,
    names: &[String],
    note: &str,
    how: &str,
    provenance: Option<&str>,
    host: &Host,
) -> Result<String, Raised> {
    let (shown, more) = listed(names);
    let listing = if names.is_empty() {
        format!("(none readable: {})", note_or_unknown(note))
    } else {
        shown
    };
    let advice = if names.is_empty() {
        "    keyless run -s <NAME> -- <the command you were going to run>".to_owned()
    } else {
        let head = names.get(..names.len().min(25)).unwrap_or_default();
        remedy(head, "    ", host)?
    };
    let reached = provenance.map_or(String::new(), |p| {
        format!("How that match was reached: {p}\n\n")
    });
    Ok(format!(
        "[{CHECK}] {target} matched the protected pattern `{pattern}`. Its content is a \
         credential, so this {how} is refused.\n\n\
         {reached}\
         The names it declares — no values: {listing}{more}\n\n\
         What keyless will do for each name above:\n\
         {advice}\n\
         There is no verb that prints a value, so re-issuing this read in another spelling \
         will not produce one.\n\n\
         The person running this session can exempt a path by adding it to `allowed` in \
         ~/.config/keyless/hooks.json, or disable this pack for a session by setting \
         KEYLESS_HOOKS_DISABLE=1 in the settings file's `env` block. A session cannot set its \
         own environment, which is the point."
    ))
}

/// `_NOT_A_COMMAND_WORD`: a head carrying one of these is not spelled like a
/// program name.
fn not_a_command_word(head: &str) -> bool {
    head.chars().any(|c| "*?[]+|()^$\\".contains(c))
}

/// Which view of the command the operand came out of, and what that
/// statement's head says about whether it was a command line at all.
#[must_use]
pub fn statement_sentence(view: &str, head: &str, cfg: &Config) -> String {
    let place = format!("The operand was read out of {view}");
    if head.is_empty() {
        return format!("{place}, in a statement with no recognised head.");
    }
    let known = |list: &[serde_json::Value]| strings(list).contains(&head);
    if !known(&cfg.non_readers)
        && !known(&cfg.interpreters)
        && !known(&cfg.pattern_tools)
        && not_a_command_word(head)
    {
        return format!(
            "{place}, in a statement whose head `{head}` carries a regex or glob \
             metacharacter rather than being spelled like a command name."
        );
    }
    format!("{place}, as an argument of `{head}`.")
}

/// One paragraph separating a credential path from a string that globbed onto
/// one. It decides nothing.
#[must_use]
pub fn provenance(protection: &Protection, candidate: &str, statement: Option<&str>) -> String {
    let sentence = match_sentence(protection, candidate);
    match statement {
        Some(statement) => format!("{sentence} {statement}"),
        None => sentence,
    }
}
