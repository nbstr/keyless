//! KL-WRITE: a credential literal in a file being written.
//!
//! The port of `hooks/keyless_hooks/checks/literal_write.py`. Two questions,
//! in this order: the EVIDENCE decides whether anything may be edited (a
//! vendor or positional finding may; a name-keyed one never), and the FILE's
//! reader decides only what happens when it may not. So a proven literal is
//! substituted with `${NAME}` where the reader expands it or the file is
//! prose, and refused elsewhere unless the path is allowed; a name-keyed match
//! is reported and never edited. A substitution that would change the file's
//! line count is refused in every destination.

use serde_json::Value;

use super::super::detail;
use super::literal_text::{
    allowed_message, deny_message, rewrite_message, unsound_message, warn_message,
};
use crate::hook::call::{Call, Slot, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::fingerprint::{self, Finding};
use crate::hook::pyos::{Host, Raised};
use crate::hook::secretpaths::is_allowed;
use crate::hook::targets::{reader_class, rewritable};
use crate::hook::verdict::Opinion;

/// The check's id, which every message opens with.
pub const CHECK: &str = "KL-WRITE";

/// The field NAME a slot points at, whatever it is nested inside.
fn slot_key(slot: &Slot) -> &str {
    match slot {
        Slot::Top(key) | Slot::Edit(_, key) => key,
    }
}

/// `_site`: the field and the line a finding sits on.
fn site(slot: &Slot, value: &str, finding: &Finding) -> String {
    let line = value
        .get(..finding.start)
        .map_or(0, |head| head.matches('\n').count())
        + 1;
    format!("{} line {line}", slot_key(slot))
}

fn sorted_unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = items.into_iter().collect();
    out.sort();
    out.dedup();
    out
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::String).collect())
}

/// KL-WRITE's verdict on one call.
///
/// # Errors
///
/// Where the Python check raises: a ported path function, on its own terms.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.kind != ToolKind::FileWrite {
        return Ok(None);
    }
    let target = call.file_path.as_str();
    let may_edit = rewritable(target);

    let mut changes: Vec<(Slot, String)> = Vec::new();
    let mut proof_kinds: Vec<&'static str> = Vec::new();
    let mut guess_kinds: Vec<&'static str> = Vec::new();
    let mut sites: Vec<String> = Vec::new();
    let mut guess_sites: Vec<String> = Vec::new();
    let mut unsafe_fields: Vec<String> = Vec::new();
    let mut seen_fields: Vec<String> = Vec::new();
    for (slot, value) in call.text_slots() {
        // `old_string` must keep matching what is on disk, and the text is
        // already there: it is neither rewritten nor judged.
        if slot_key(&slot) == "old_string" {
            continue;
        }
        let findings = fingerprint::scan(value, 64);
        if findings.is_empty() {
            continue;
        }
        seen_fields.push(slot_key(&slot).to_owned());
        let (proof, guess): (Vec<&Finding>, Vec<&Finding>) = findings
            .iter()
            .partition(|f| fingerprint::may_substitute(f.kind));
        proof_kinds.extend(proof.iter().map(|f| f.kind));
        guess_kinds.extend(guess.iter().map(|f| f.kind));
        guess_sites.extend(guess.iter().map(|f| site(&slot, value, f)));
        if proof.is_empty() {
            continue;
        }
        // Computed for every destination and used only where this check edits:
        // a substitution that changes the line count is a scanner defect,
        // refused wherever it shows up.
        let new_value = fingerprint::apply(value, &proof);
        if value.matches('\n').count() != new_value.matches('\n').count() {
            unsafe_fields.push(slot_key(&slot).to_owned());
            continue;
        }
        if !may_edit {
            continue;
        }
        sites.extend(proof.iter().map(|f| site(&slot, value, f)));
        changes.push((slot, new_value));
    }

    if !unsafe_fields.is_empty() {
        let fields = sorted_unique(unsafe_fields);
        return Ok(Some(Opinion::Deny {
            message: unsound_message(target, &fields),
            detail: detail(vec![
                ("reason", Value::from("rewrite_would_not_preserve_lines")),
                ("fields", strings(&fields)),
            ]),
        }));
    }

    if proof_kinds.is_empty() && guess_kinds.is_empty() {
        return Ok(None);
    }

    let fields = sorted_unique(seen_fields);
    let reader = Value::from(reader_class(target).as_str());
    let shapes_of = |kinds: &[&str]| -> Vec<String> {
        let mut all = sorted_unique(kinds.iter().map(|k| (*k).to_owned()));
        all.truncate(8);
        all
    };

    if !changes.is_empty() {
        let shapes = shapes_of(&proof_kinds);
        let edited = sorted_unique(changes.iter().map(|(slot, _)| slot_key(slot).to_owned()));
        let message = rewrite_message(
            target,
            proof_kinds.len(),
            &shapes,
            &edited,
            &sites,
            &guess_sites,
        );
        return Ok(Some(Opinion::Rewrite {
            message,
            fields: call.rebuild(&changes),
        }));
    }

    if !proof_kinds.is_empty() {
        let shapes = shapes_of(&proof_kinds);
        let host = Host::from_process();
        let mut pairs = vec![
            ("fields", strings(&fields)),
            ("reader", reader),
            ("shapes", strings(&shapes)),
        ];
        return Ok(Some(
            match is_allowed(target, &call.cwd, &cfg.allowed, true, &host)? {
                None => Opinion::Deny {
                    message: deny_message(target, proof_kinds.len(), &shapes),
                    detail: detail(pairs),
                },
                Some(allowed) => {
                    let message = allowed_message(target, &shapes, &allowed);
                    pairs.push(("allowed_by", Value::String(allowed)));
                    Opinion::Warn {
                        message,
                        detail: detail(pairs),
                    }
                }
            },
        ));
    }

    let shapes = shapes_of(&guess_kinds);
    Ok(Some(Opinion::Warn {
        message: warn_message(target, guess_kinds.len(), &guess_sites),
        detail: detail(vec![
            ("fields", strings(&fields)),
            ("reader", reader),
            ("shapes", strings(&shapes)),
        ]),
    }))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "literal_tests.rs"]
mod tests;
