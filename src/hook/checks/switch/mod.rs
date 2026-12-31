//! KL-SWITCH: turning the pack off, or rewriting the files that configure it,
//! is not something a tool call inside this session reaches.
//!
//! Four shapes, one refusal: the disable/uninstall verb ([`verb`]), a tool
//! write aimed at the pack's own config, a shell write to the same files
//! ([`guardfile`]), and a write to the Claude Code settings entries that
//! register the pack ([`settings`]); then the same acts inside a script file
//! the call runs ([`scripts`]). `hooks.json` and `.keyless-hooks.json` are the
//! guard config and stay refused in every spelling; keyless's `config.json` may
//! only GAIN names under `secrets`, judged on content. This is
//! `hooks/keyless_hooks/checks/switch.py` and its three siblings, where every
//! rule is argued.

mod guardfile;
pub mod messages;
mod scripts;
mod settings;
mod settings_messages;
mod targets;
mod verb;

use serde_json::Value;

use super::{detail, strings};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::declarations::{adds_only_names, read_bounded, written_content};
use crate::hook::event::Event;
use crate::hook::pyos::{Host, Raised};
use crate::hook::secretpaths::resolve;
use crate::hook::shell::strip_heredocs;
use crate::hook::shell::text::py_strip;
use crate::hook::verdict::Opinion;
use messages::{Kind, message};
use targets::{Role, guard_role, guard_target_sets, guard_targets, is_guard_path};

pub const CHECK: &str = "KL-SWITCH";

const WRITE_TOOLS: &[&str] = &["Write", "Edit", "MultiEdit", "NotebookEdit"];
/// The project-layer guard file, matched by basename at any depth.
pub(super) const PROJECT_GUARD_BASENAME: &str = ".keyless-hooks.json";
/// Entering or creating a directory writes nothing in it.
pub(super) const DIR_SAFE_HEADS: &[&str] = &["cd", "pushd", "mkdir"];

/// The KL-SWITCH check.
///
/// # Errors
///
/// Where a ported path function raises.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse {
        return Ok(None);
    }
    let host = Host::from_process();
    if WRITE_TOOLS.contains(&call.tool.as_str()) {
        if let Some(hit) = tool_write_hit(call, &host)? {
            return Ok(Some(hit));
        }
        return settings::tool_write_hit(call, &host);
    }
    if call.tool != "Bash" {
        return Ok(None);
    }
    let cmd = call.command.as_str();
    if py_strip(cmd).is_empty() {
        return Ok(None);
    }
    let interpreters = strings(&cfg.interpreters);
    // Nearly no Bash call can name the switch or a guard file; a substring
    // test on the command with quotes and backslashes collapsed settles those.
    let flat = collapse(cmd);
    // Blanked here-document bodies, computed once a scan needs them.
    let base = std::cell::OnceCell::new();
    let scan = Scan {
        cmd,
        flat: &flat,
        base: &base,
        call,
        interpreters: &interpreters,
        host: &host,
    };
    if (flat.contains("keyless") || flat.contains("uninstall"))
        && let Some(hit) = verb::scan(cmd, scan.base(), &interpreters)
    {
        return Ok(Some(hit));
    }
    if let Some(hit) = guardfile::shell_write_hit(&scan)? {
        return Ok(Some(hit));
    }
    if let Some(hit) = settings::shell_write_hit(&scan)? {
        return Ok(Some(hit));
    }
    scripts::script_hit(call, cfg, &interpreters, &host)
}

/// One Bash call, as both shell scans read it.
pub(super) struct Scan<'a> {
    pub cmd: &'a str,
    pub flat: &'a str,
    base: &'a std::cell::OnceCell<String>,
    pub call: &'a Call,
    pub interpreters: &'a [&'a str],
    pub host: &'a Host,
}

impl Scan<'_> {
    /// The command with here-document bodies blanked.
    pub fn base(&self) -> &str {
        self.base.get_or_init(|| strip_heredocs(self.cmd))
    }
}

/// `_collapse`: the text with quotes and backslashes removed.
pub(super) fn collapse(text: &str) -> String {
    text.replace(['\'', '"', '\\'], "")
}

/// A refusal with its decision row's detail.
pub(super) fn deny(message: String, pairs: Vec<(&str, Value)>) -> Opinion {
    Opinion::Deny {
        message,
        detail: detail(pairs),
    }
}

fn tool_write_hit(call: &Call, host: &Host) -> Result<Option<Opinion>, Raised> {
    let (guard, declared) = guard_target_sets(host);
    let Some(role) = guard_role(&call.file_path, &call.cwd, &guard, &declared, host)? else {
        return Ok(None);
    };
    if role == Role::Declarations && declares_a_name(call, host)? {
        return Ok(None);
    }
    let kind = if role == Role::Declarations {
        Kind::DeclarationsWrite
    } else {
        Kind::ToolWrite
    };
    Ok(Some(deny(
        message(kind),
        vec![
            ("tool", Value::String(call.tool.clone())),
            ("role", Value::String(role.code().to_owned())),
        ],
    )))
}

/// `_declares_a_name`: the write leaves `config.json` holding the same
/// document plus one or more new `secrets` keys. Read now, never remembered.
fn declares_a_name(call: &Call, host: &Host) -> Result<bool, Raised> {
    let Some(target) = resolve(&call.file_path, &call.cwd, host)? else {
        return Ok(false);
    };
    let Some(before) = read_bounded(&target) else {
        return Ok(false);
    };
    let Some(after) = written_content(call, &before) else {
        return Ok(false);
    };
    Ok(adds_only_names(&before, &after))
}

/// `_shell_write_refusal`: refused whichever file it names; only the wording
/// depends on which.
pub(super) fn shell_write_refusal(
    candidate: &str,
    cwd: &str,
    head: &str,
    host: &Host,
) -> Result<Opinion, Raised> {
    let (guard, declared) = guard_target_sets(host);
    let role = guard_role(candidate, cwd, &guard, &declared, host)?;
    let kind = if role == Some(Role::Declarations) {
        Kind::DeclarationsShellWrite
    } else {
        Kind::ShellWrite
    };
    Ok(deny(
        message(kind),
        vec![
            ("head", Value::String(head.to_owned())),
            (
                "role",
                Value::String(role.unwrap_or(Role::Guard).code().to_owned()),
            ),
        ],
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
#[path = "tests.rs"]
mod tests;
