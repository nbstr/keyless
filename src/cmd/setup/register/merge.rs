//! The merge into a Claude Code settings document and the removal from it, as
//! pure functions over the document and the receipt's `claude` slice.
//!
//! # What a merge does to each event
//!
//! For each pointer (`PreToolUse`, `PostToolUse` and, unless `--no-guide`,
//! `SessionStart`), in this order, the first that applies:
//!
//! 1. **The pointer is there.** It is kept. A guard's limit is moved to the one
//!    setup registers: a `timeout` below 60 is raised to 60, a longer one is
//!    kept, and the flag is set to the timeout. A pointer whose binary is gone
//!    is moved to this binary. Any Python entry left on the event is removed,
//!    because the pointer already does its job.
//! 2. **A Python entry is there**, in the `python3 <script>` form or any shell
//!    program whose words name `keyless_hook.py`. The first is replaced IN
//!    PLACE by the pointer, keeping its group, its matcher and its other
//!    fields, and any further one is removed. The event is recorded, because
//!    setup put the pointer there. This happens whether or not the receipt
//!    records the entry: the script it names is not shipped any more, and a
//!    missing script makes `python3` exit 2, which blocks every call.
//! 3. **A script of somebody's runs the pack.** Nothing is edited. The file and
//!    the line to change are reported.
//! 4. **Nothing is there.** The pointer is added, unless the receipt records
//!    having added one before: then somebody removed it, and it comes back only
//!    with `--restore`.
//!
//! # The record holds what setup did, never what it found
//!
//! An event is recorded when setup added or migrated its entry, and the
//! permission rules when setup added them. A handler or a rule that was
//! already there belongs to whoever put it there, and uninstall, which removes
//! only what the record names, leaves it.

use std::path::Path;

use crate::cmd::receipt::ClaudeRecord;

use super::forwarder::Forwarder;
use super::json::Json;
use super::pointer::{Handler, Pointer, STATUS_MESSAGE};
use super::rules::{ALLOW, DENY, add_rules};
use super::sites::{Site, handler_at, remove_sites, survey};
use super::words::quote;

/// What a merge is asked to do beyond the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Put back what the record says setup added and somebody removed.
    pub restore: bool,
    /// Register the `SessionStart` pointer.
    pub with_guide: bool,
}

/// A merge's result.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Merged {
    /// The document to write.
    pub(crate) doc: Json,
    /// The record to keep.
    pub(crate) record: ClaudeRecord,
    /// What changed, one line each. Empty means nothing to do.
    pub(crate) changes: Vec<String>,
    /// What was found and deliberately left, one line each.
    pub(crate) notes: Vec<String>,
}

/// Seconds as the engine reads them back: `60` for 60 and 60.0, `90.5`.
fn seconds_text(value: f64) -> String {
    if value.fract() == 0.0 && value < 1e15 {
        format!("{value:.0}")
    } else {
        format!("{value}")
    }
}

/// Move one of our guard pointers to the limit setup registers, and to this
/// binary when the one it names is gone. Returns what changed.
fn move_pointer(
    handler: &mut Json,
    pointer: Pointer,
    named: &str,
    flag: Option<&str>,
    bin: &Path,
) -> Vec<String> {
    let mut changes = Vec::new();
    let event = pointer.event();
    // Only a binary that is not there is replaced: one that is there and is
    // another copy is somebody's choice, and doctor names it.
    let gone = Path::new(named) != bin && !Path::new(named).is_file();
    let word = if gone {
        changes.push(format!(
            "pointed the {event} handler at {}, because {named} is not there",
            bin.display()
        ));
        quote(&bin.display().to_string())
    } else {
        quote(named)
    };
    if !pointer.is_guard() {
        if gone {
            handler.set("command", Json::String(pointer.command_from(&word, "")));
        }
        return changes;
    }
    let wanted = pointer.seconds();
    #[allow(clippy::cast_precision_loss)]
    let floor = wanted as f64;
    let timeout = handler.get("timeout").and_then(Json::as_seconds);
    let limit = match timeout {
        Some(current) if current >= floor => current,
        _ => {
            handler.set("timeout", Json::seconds(wanted));
            floor
        }
    };
    let text = seconds_text(limit);
    let command = pointer.command_from(&word, &text);
    let moved = timeout.is_none_or(|current| current < floor) || flag != Some(text.as_str());
    if moved || gone {
        handler.set("command", Json::String(command));
    }
    if moved {
        changes.push(format!(
            "moved the {event} handler to a {text}-second limit"
        ));
    }
    changes
}

/// Replace the Python handler at `site` with `pointer`, in place.
fn replace_python(handler: &mut Json, pointer: Pointer, bin: &Path) -> String {
    let wanted = pointer.seconds();
    #[allow(clippy::cast_precision_loss)]
    let floor = wanted as f64;
    let limit = match handler.get("timeout").and_then(Json::as_seconds) {
        Some(current) if current >= floor => current,
        _ => {
            handler.set("timeout", Json::seconds(wanted));
            floor
        }
    };
    let command = pointer.command_from(&quote(&bin.display().to_string()), &seconds_text(limit));
    handler.set("type", Json::String("command".into()));
    handler.set("command", Json::String(command.clone()));
    if handler.get("statusMessage").is_none() {
        handler.set("statusMessage", Json::String(STATUS_MESSAGE.into()));
    }
    format!(
        "replaced the {} entry that ran the Python pack with `{command}`",
        pointer.event()
    )
}

/// Merge setup's entries into `doc`.
///
/// # Errors
///
/// `hooks`, an event under it, `permissions` or a list under it has a shape
/// that cannot be merged into. Nothing is changed.
pub(crate) fn merge(
    doc: &Json,
    bin: &Path,
    record: &ClaudeRecord,
    options: Options,
    forwarder: &dyn Fn(&str) -> Option<Forwarder>,
) -> Result<Merged, String> {
    let mut out = doc.clone();
    let mut record = record.clone();
    let mut changes = Vec::new();
    let mut notes = Vec::new();

    let had_hooks = out.get("hooks").is_some();
    if !had_hooks {
        out.set("hooks", Json::object());
    }
    let Some(hooks @ Json::Object(_)) = out.get_mut("hooks") else {
        return Err("`hooks` in the settings file is not an object".into());
    };

    for pointer in Pointer::ALL {
        if pointer == Pointer::Guide && !options.with_guide {
            continue;
        }
        let event = pointer.event();
        let had_event = hooks.get(event).is_some();
        if !had_event {
            hooks.set(event, Json::Array(Vec::new()));
        }
        let Some(Json::Array(groups)) = hooks.get_mut(event) else {
            return Err(format!("`hooks.{event}` is not a list"));
        };
        let found = survey(groups);
        let ours: Vec<_> = found
            .iter()
            .filter_map(|(site, handler, _)| match handler {
                Handler::Ours {
                    pointer: p,
                    bin,
                    seconds,
                } if *p == pointer => Some((*site, bin.clone(), seconds.clone())),
                _ => None,
            })
            .collect();
        let pythons: Vec<Site> = found
            .iter()
            .filter(|(_, handler, _)| *handler == Handler::Python)
            .map(|(site, _, _)| *site)
            .collect();
        let through = found
            .iter()
            .filter(|(_, handler, _)| *handler == Handler::Foreign)
            .find_map(|(_, _, command)| forwarder(command));
        let guarded = !ours.is_empty() || !pythons.is_empty();

        if let Some((site, named, flag)) = ours.first() {
            if let Some(handler) = handler_at(groups, *site) {
                changes.extend(move_pointer(handler, pointer, named, flag.as_deref(), bin));
            }
            if !pythons.is_empty() {
                changes.push(format!(
                    "removed the {event} entry that ran the Python pack; the binary's \
                     pointer beside it already does its job"
                ));
                remove_sites(groups, pythons);
            }
        } else if let Some((first, rest)) = pythons.split_first() {
            if let Some(handler) = handler_at(groups, *first) {
                changes.push(replace_python(handler, pointer, bin));
            }
            if !rest.is_empty() {
                changes.push(format!(
                    "removed {} more {event} entr{} that ran the Python pack",
                    rest.len(),
                    if rest.len() == 1 { "y" } else { "ies" }
                ));
                remove_sites(groups, rest.to_vec());
            }
            if !record.events.iter().any(|known| known == event) {
                record.events.push(event.to_owned());
            }
        } else if let Some(through) = &through {
            notes.push(format!(
                "{event} reaches the Python pack through {}, line {}, which is not \
                 keyless's to edit. Change that line to run `{}`",
                through.file.display(),
                through.line,
                pointer.command(bin, pointer.seconds())
            ));
        } else if found
            .iter()
            .any(|(_, handler, _)| *handler == Handler::OtherKeyless)
        {
            notes.push(format!(
                "{event} already runs keyless in a form setup does not write; it is \
                 left as it is"
            ));
        } else if record.events.iter().any(|known| known == event) && !options.restore {
            notes.push(format!(
                "left alone: a {event} handler you removed. `{} setup --restore` puts it back",
                crate::NAME
            ));
        } else {
            let mut group = Json::object();
            group.set("hooks", Json::Array(vec![pointer.handler(bin)]));
            groups.push(group);
            changes.push(format!("added a {event} handler"));
            if !record.events.iter().any(|known| known == event) {
                record.events.push(event.to_owned());
            }
        }

        // A script of somebody's that also runs the pack, beside the entry
        // setup keeps: named, never edited, since the pointer already guards
        // the event and the script would run the guards a second time.
        if guarded && let Some(through) = &through {
            notes.push(format!(
                "{event} also reaches the Python pack through {}, line {}, which is not \
                 keyless's to edit. The pointer already guards {event}, so that line can go",
                through.file.display(),
                through.line
            ));
        }

        if !had_event && groups.is_empty() {
            hooks.remove(event);
        }
    }

    // A Python entry on an event setup does not register: reported, not
    // touched, because what replaces it there is not setup's to say.
    if let Json::Object(events) = &*hooks {
        for (event, groups) in events {
            if Pointer::for_event(event).is_some_and(|p| p != Pointer::Guide || options.with_guide)
            {
                continue;
            }
            if let Json::Array(groups) = groups
                && survey(groups)
                    .iter()
                    .any(|(_, handler, _)| *handler == Handler::Python)
            {
                notes.push(format!(
                    "{event} runs the Python pack, on an event setup does not register \
                     there; it is left as it is"
                ));
            }
        }
    }

    if !had_hooks && hooks.is_empty_container() {
        out.remove("hooks");
    }

    record.allow = add_rules(
        &mut out,
        "allow",
        &ALLOW,
        &record.allow,
        options.restore,
        &mut changes,
        &mut notes,
    )?;
    record.deny = add_rules(
        &mut out,
        "deny",
        &DENY,
        &record.deny,
        options.restore,
        &mut changes,
        &mut notes,
    )?;

    Ok(Merged {
        doc: out,
        record,
        changes,
        notes,
    })
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "migrate_tests.rs"]
mod migrate_tests;
