//! KL-DEST: a credential file is not written through a tool that copies it
//! first.
//!
//! The port of `hooks/keyless_hooks/checks/dest_write.py`. Before a write tool
//! applies, the host copies the destination's current content, verbatim, into
//! its file history; one edit copies a whole credential file. The
//! classification is `is_protected`, the same call and lists KL-FILE reads, so
//! a path refused to READ is refused to OVERWRITE. It fires only where a copy
//! happens: a write creating a protected path is KL-WRITE's, and a deny here
//! would throw away KL-WRITE's rewrite. The reasoning behind each rule is
//! written in the Python module and stays there until it is deleted.

use serde_json::Value;

use super::{detail, isfile, listed, names_for, note_or_unknown, prefix, remedy};
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::{Host, Raised};
use crate::hook::secretpaths::{is_protected, resolve};
use crate::hook::verdict::Opinion;

/// The check's id, which every message opens with.
pub const CHECK: &str = "KL-DEST";

/// KL-DEST's verdict on one call.
///
/// # Errors
///
/// Where the Python check raises: a ported path function, on its own terms.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.kind != ToolKind::FileWrite {
        return Ok(None);
    }
    let path = call.file_path.as_str();
    if path.is_empty() {
        return Ok(None);
    }
    let host = Host::from_process();
    let Some(protection) =
        is_protected(path, &call.cwd, &cfg.protected, &cfg.allowed, true, &host)?
    else {
        return Ok(None);
    };
    // The verb is the tool's own name, so the message reads as one sentence.
    let verb = call.tool.as_str();
    let tool = Value::String(call.tool.clone());
    let pattern = Value::String(protection.pattern.clone());
    let Some(resolved) = resolve(path, &call.cwd, &host)? else {
        // Protected, and which file it is cannot be said, so neither can
        // whether a copy will be taken. Refuse rather than guess.
        let message = deny_text(
            path,
            &protection.pattern,
            &[],
            "unresolvable path",
            verb,
            &host,
        )?;
        return Ok(Some(Opinion::Deny {
            message,
            detail: detail(vec![
                ("path", Value::String(prefix(path, 160))),
                ("pattern", pattern),
                ("names", Value::from(0)),
                ("tool", tool),
                ("resolved", Value::Bool(false)),
            ]),
        }));
    };
    if !isfile(&resolved) {
        // Nothing on disk, so nothing is copied.
        return Ok(None);
    }
    let (names, note) = names_for(&resolved);
    let message = deny_text(&resolved, &protection.pattern, &names, note, verb, &host)?;
    Ok(Some(Opinion::Deny {
        message,
        detail: detail(vec![
            ("path", Value::String(prefix(&resolved, 160))),
            ("pattern", pattern),
            ("names", Value::from(names.len())),
            ("tool", tool),
            ("resolved", Value::Bool(true)),
        ]),
    }))
}

/// The refusal: fact, consequence, a runnable action, and how to switch it
/// off. Every byte is a literal here or a name `names_in` validated whole.
fn deny_text(
    target: &str,
    pattern: &str,
    names: &[String],
    note: &str,
    verb: &str,
    host: &Host,
) -> Result<String, Raised> {
    let (inventory, advice) = if names.is_empty() {
        (
            format!(
                "Names could not be read from it ({}).",
                note_or_unknown(note)
            ),
            "        keyless run -s <NAME> -- <the command that needs it>".to_owned(),
        )
    } else {
        let (shown, more) = listed(names);
        let head = names.get(..names.len().min(25)).unwrap_or_default();
        (
            format!(
                "The {} name(s) that copy would contain — no values: {shown}{more}",
                names.len()
            ),
            remedy(head, "        ", host)?,
        )
    };
    Ok(format!(
        "[{CHECK}] {target} matched the protected pattern `{pattern}`. Its content is a \
         credential, so this {verb} is refused.\n\n\
         The refusal is about the COPY, not about the edit. Before a write tool applies, the \
         host writes the destination's current on-disk content, verbatim and unredacted, to\n\
         \x20   ~/.claude/file-history/<session id>/<sha256 of the path>@v<N>\n\
         That copy outlives the file, it is never redacted, and a resumed session duplicates \
         it into a new directory. One edit copies the whole file.\n\n\
         {inventory}\n\n\
         What still works:\n\
         \x20 * Change a value that is NOT itself a secret, in place, from the shell — an \
         in-place shell edit is not copied:\n\
         \x20       sed -i '' 's|^SOME_HOST=.*|SOME_HOST=new.example|' {target}\n\
         \x20 * Use a value without reading it — what keyless will do for each name above:\n\
         {advice}\n\n\
         If this path holds no real secret — a fixture, a template, an example — add it to \
         `allowed` in ~/.config/keyless/hooks.json and this refusal stops for it. The person \
         running this session can disable the whole pack for a session with \
         KEYLESS_HOOKS_DISABLE=1 in the settings file's `env` block. A session cannot set its \
         own environment, which is the point. Re-issuing this write in another spelling will \
         not produce a different answer."
    ))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "dest_write_tests.rs"]
mod tests;
