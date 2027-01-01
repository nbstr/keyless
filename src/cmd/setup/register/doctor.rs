//! Doctor's rows about Claude Code's pointers: each one there or removed,
//! whether the binary it names is there and is this one, a live probe of the
//! guard and of the guide, a script of somebody's that still runs the Python
//! pack, and a `disableAllHooks` that turns every hook off.
//!
//! A registration is not proof that a guard fires, so a pointer is proven
//! only by running its command exactly as written, through `sh -c` as Claude
//! Code runs it, on a read of a synthetic credential file this module creates,
//! and seeing the refusal or the names-only rewrite come back. The file holds
//! no value of anybody's; it is written and removed here.

use std::path::{Path, PathBuf};

use crate::cmd::receipt::{ClaudeRecord, digest_of};
use crate::cmd::status::Mark;

use super::Found;
use super::Row;
use super::forwarder::forwarder;
use super::json::{Json, parse};
use super::pointer::{Handler, Pointer};
use super::probe::{probe_guard, probe_guide, version_of};
use super::sites::survey;

/// The settings layers in a Claude directory doctor reads for the switch.
const LAYERS: [&str; 2] = ["settings.json", "settings.local.json"];

/// What doctor needs beyond the file itself.
#[derive(Debug, Clone, Copy)]
pub struct Probe<'a> {
    /// Whether to run the pointers. False when the guards are switched off or
    /// observing, where a guard that lets the read through is doing its job.
    pub run: bool,
    /// The receipt's record of what setup added.
    pub recorded: Option<&'a ClaudeRecord>,
}

/// Seconds from a positive `timeout`.
fn timeout_of(handler: &Json) -> Option<f64> {
    handler.get("timeout").and_then(Json::as_seconds)
}

/// The rows for `found`'s settings file, naming `bin` as this binary.
#[must_use]
pub(super) fn rows(
    found: &Found,
    bin: &Path,
    home: Option<&Path>,
    recorded: Option<&ClaudeRecord>,
) -> Vec<Row> {
    rows_with(
        found,
        bin,
        home,
        Probe {
            run: true,
            recorded,
        },
    )
}

/// [`rows`], with the probe said out loud.
#[must_use]
pub fn rows_with(found: &Found, bin: &Path, home: Option<&Path>, probe: Probe<'_>) -> Vec<Row> {
    let mut out = Vec::new();
    for layer in LAYERS {
        let path = found.dir.join(layer);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if parse(&text).is_ok_and(|doc| doc.get("disableAllHooks") == Some(&Json::Bool(true))) {
            out.push(Row {
                mark: Mark::Broken,
                subject: "switch",
                state: "broken",
                detail: format!(
                    "`disableAllHooks` is true in {}, so Claude Code runs no hook at all, \
                     keyless's included",
                    path.display()
                ),
                action: Some("remove it from that file".into()),
            });
        }
    }

    let Ok(text) = std::fs::read_to_string(&found.settings) else {
        return out;
    };
    // A file that does not parse is reported by the Python entries' rows,
    // which read the same file.
    let Ok(doc) = parse(&text) else {
        return out;
    };
    for pointer in Pointer::ALL {
        let event = pointer.event();
        let groups = match doc.get("hooks").and_then(|hooks| hooks.get(event)) {
            Some(Json::Array(groups)) => groups.as_slice(),
            _ => &[],
        };
        let found_here = survey(groups);
        let ours = found_here
            .iter()
            .find_map(|((g, h), handler, command)| match handler {
                Handler::Ours {
                    pointer: p,
                    bin: named,
                    ..
                } if *p == pointer => {
                    let entry = match groups.get(*g).and_then(|group| group.get("hooks")) {
                        Some(Json::Array(handlers)) => handlers.get(*h),
                        _ => None,
                    };
                    Some((named.clone(), command.clone(), entry.and_then(timeout_of)))
                }
                _ => None,
            });
        let keyless_here = ours.is_some()
            || found_here
                .iter()
                .any(|(_, handler, _)| *handler == Handler::Python);
        // A Python entry gets its own rows from the Python entries' report.
        if let Some((named, command, timeout)) = ours {
            out.extend(pointer_rows(
                pointer, &named, &command, timeout, bin, probe.run,
            ));
        }
        // A script that runs the Python pack is red wherever it is, beside a
        // pointer too: its script exits 2 the day the file goes, and while it
        // is there it runs the guards a second time.
        if let Some(through) = found_here
            .iter()
            .filter(|(_, handler, _)| *handler == Handler::Foreign)
            .find_map(|(_, _, command)| forwarder(command, home))
        {
            out.push(Row {
                mark: Mark::Broken,
                subject: "hook",
                state: "broken",
                detail: format!(
                    "{event}: {}, line {}, runs the Python pack, whose script is not \
                     shipped any more; python3 exits 2 on a missing script and Claude \
                     Code reads exit 2 as a block",
                    through.file.display(),
                    through.line
                ),
                action: Some(format!(
                    "change that line to run `{}`",
                    pointer.command(bin, pointer.seconds())
                )),
            });
            continue;
        }
        if keyless_here {
            continue;
        }
        if probe
            .recorded
            .is_some_and(|record| record.events.iter().any(|known| known == event))
        {
            out.push(Row {
                mark: Mark::NotSetUp,
                subject: "hook",
                state: "absent",
                detail: format!("{event}: setup added this pointer and it is no longer there"),
                action: Some(format!("{} setup --restore   puts it back", crate::NAME)),
            });
        }
    }
    out
}

/// The rows for one pointer that is there.
fn pointer_rows(
    pointer: Pointer,
    named: &str,
    command: &str,
    timeout: Option<f64>,
    bin: &Path,
    run: bool,
) -> Vec<Row> {
    let event = pointer.event();
    let mut out = Vec::new();
    let named_path = PathBuf::from(named);
    if !named_path.is_file() {
        out.push(Row {
            mark: Mark::Broken,
            subject: "hook",
            state: "broken",
            detail: format!(
                "{event}: {named} is not there. The shell exits 127 and Claude Code lets \
                 the call through, so {}",
                if pointer.is_guard() {
                    "no guard runs"
                } else {
                    "no session is given the guide"
                }
            ),
            action: Some(format!("{} setup   points it at this binary", crate::NAME)),
        });
        return out;
    }
    // The same file, or a copy of it byte for byte. A version string cannot
    // say this: every build of one release prints the same one (#231).
    let same = match (named_path.canonicalize(), bin.canonicalize()) {
        (Ok(a), Ok(b)) if a == b => true,
        _ => match (std::fs::read(&named_path), std::fs::read(bin)) {
            (Ok(a), Ok(b)) => digest_of(&a) == digest_of(&b),
            _ => false,
        },
    };
    if !same {
        let version = version_of(&named_path);
        let ours = format!("{} {}", crate::NAME, env!("CARGO_PKG_VERSION"));
        out.push(Row {
            mark: Mark::NotSetUp,
            subject: "hook",
            state: "stale",
            detail: format!(
                "{event}: names {named}, which answers `{}`; it is another build than \
                 this binary ({}, {ours})",
                version.as_deref().unwrap_or("nothing to --version"),
                bin.display()
            ),
            action: Some(format!(
                "run `{} setup` with the binary you mean the pointers to name",
                crate::NAME
            )),
        });
    }
    if pointer.is_guard()
        && let Some(row) = crate::cmd::doctor::limit_row(event, command, timeout)
    {
        out.push(row);
    }
    if !run || pointer == Pointer::PostToolUse {
        return out;
    }
    let (proven, what) = match pointer {
        Pointer::PreToolUse => (
            probe_guard(command),
            "refused a read of a synthetic credential file",
        ),
        Pointer::Guide => (
            probe_guide(command),
            "printed the guide in the shape a session adds",
        ),
        Pointer::PostToolUse => return out,
    };
    out.push(match proven {
        Ok(()) => Row {
            mark: Mark::Proven,
            subject: "hook",
            state: "proven",
            detail: format!("{event}: run as written, {what}"),
            action: None,
        },
        Err(why) => Row {
            mark: Mark::Broken,
            subject: "hook",
            state: "broken",
            detail: format!("{event}: run as written, it {why}"),
            action: None,
        },
    });
    out
}

#[cfg(test)]
#[path = "doctor_tests.rs"]
mod tests;
