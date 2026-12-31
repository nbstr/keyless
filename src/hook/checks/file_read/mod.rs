//! KL-FILE: a file whose content is a credential is not read in plaintext.
//!
//! The port of `hooks/keyless_hooks/checks/file_read.py`. Two behaviours,
//! chosen by what the host lets the engine substitute:
//!
//! ```text
//! Read / NotebookRead   REWRITE to a names-only view of the same file
//! Grep / Bash           DENY, carrying the names inline
//! ```
//!
//! [`view`] writes the names-only view, [`bash`] finds every text a command
//! and its scripts run, [`statements`] judges each statement's operands in
//! every directory it may run in, and [`message`] holds the refusal. A
//! property read in inline code ([`member_reads`]) and an option's pattern or
//! message ([`option_roles`]) are not paths. The reasoning behind each rule is
//! written in the Python module and stays there until it is deleted.

mod bash;
mod flatten;
mod member_reads;
mod message;
mod needle;
mod option_roles;
mod statements;
pub(crate) mod view;

use serde_json::{Map, Value};

use super::{detail, names_for, prefix};
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::{Host, Raised};
use crate::hook::secretpaths::{Protection, is_protected, names_in, resolve};
use crate::hook::verdict::Opinion;
use message::{deny_text, provenance};

/// The check's id, which every message opens with.
pub const CHECK: &str = "KL-FILE";

/// KL-FILE's verdict on one call.
///
/// # Errors
///
/// Where the Python check raises: a ported path function, on its own terms.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse {
        return Ok(None);
    }
    let host = Host::from_process();
    match call.kind {
        ToolKind::FileRead => read_rewrite(call, cfg, &host),
        // `Glob` is a search tool too, and the Python check never judged it.
        ToolKind::Search if call.tool == "Grep" => grep_deny(call, cfg, &host),
        ToolKind::Shell => bash::bash_deny(call, cfg, &host),
        _ => Ok(None),
    }
}

/// The deny for a protected path this process cannot resolve: "the file is not
/// there" and "I could not look" are the same empty answer, and only one of
/// them is safe.
fn unresolvable(
    path: &str,
    protection: &Protection,
    tool: &str,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let message = deny_text(
        path,
        &protection.pattern,
        &[],
        "unresolvable path",
        tool,
        Some(&provenance(protection, path, None)),
        host,
    )?;
    Ok(Some(Opinion::Deny {
        message,
        detail: detail(vec![
            ("path", Value::String(prefix(path, 120))),
            ("pattern", Value::String(protection.pattern.clone())),
            ("names", Value::from(0)),
            (
                "origin",
                Value::String(protection.origin.as_str().to_owned()),
            ),
        ]),
    }))
}

/// The detail of a deny about a resolved file.
fn resolved_detail(resolved: &str, protection: &Protection, names: usize) -> Map<String, Value> {
    detail(vec![
        ("path", Value::String(resolved.to_owned())),
        ("pattern", Value::String(protection.pattern.clone())),
        ("names", Value::from(names)),
        (
            "origin",
            Value::String(protection.origin.as_str().to_owned()),
        ),
    ])
}

/// A protected `Read` is redirected to a names-only view; where the view
/// cannot be written it is refused instead, never let through.
fn read_rewrite(call: &Call, cfg: &Config, host: &Host) -> Result<Option<Opinion>, Raised> {
    let path = call.file_path.as_str();
    if path.is_empty() {
        return Ok(None);
    }
    let Some(protection) = is_protected(path, &call.cwd, &cfg.protected, &cfg.allowed, true, host)?
    else {
        return Ok(None);
    };
    let Some(resolved) = resolve(path, &call.cwd, host)? else {
        return unresolvable(path, &protection, "Read", host);
    };
    if !super::isfile(&resolved) {
        return Ok(None);
    }
    let (names, note) = names_in(&resolved);
    let Some(view) = view::write_view(&resolved, &names, note, host)? else {
        let message = deny_text(
            &resolved,
            &protection.pattern,
            &names,
            note,
            "Read",
            Some(&provenance(&protection, path, None)),
            host,
        )?;
        return Ok(Some(Opinion::Deny {
            message,
            detail: resolved_detail(&resolved, &protection, names.len()),
        }));
    };
    let message = format!(
        "[{CHECK}] {resolved} matched the protected pattern `{}`, so this Read was redirected \
         to a names-only view at {view}. The {} name(s) it declares are listed there, each \
         with what keyless will actually do for it; no value is, and the plaintext is not \
         obtainable in this session.",
        protection.pattern,
        names.len()
    );
    let mut fields = Map::new();
    fields.insert("file_path".to_owned(), Value::String(view));
    Ok(Some(Opinion::Rewrite { message, fields }))
}

/// A `Grep` over one protected file is refused; a directory is not a
/// protected file.
fn grep_deny(call: &Call, cfg: &Config, host: &Host) -> Result<Option<Opinion>, Raised> {
    let path = match call.input.get("path") {
        Some(Value::String(path)) if !path.is_empty() => path.as_str(),
        _ => return Ok(None),
    };
    let Some(protection) = is_protected(path, &call.cwd, &cfg.protected, &cfg.allowed, true, host)?
    else {
        return Ok(None);
    };
    let Some(resolved) = resolve(path, &call.cwd, host)? else {
        return unresolvable(path, &protection, "Grep", host);
    };
    if !super::isfile(&resolved) {
        return Ok(None);
    }
    let (names, note) = names_for(&resolved);
    let message = deny_text(
        &resolved,
        &protection.pattern,
        &names,
        note,
        "Grep",
        Some(&provenance(&protection, path, None)),
        host,
    )?;
    Ok(Some(Opinion::Deny {
        message,
        detail: resolved_detail(&resolved, &protection, names.len()),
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
#[path = "../file_read_tests.rs"]
mod tests;
