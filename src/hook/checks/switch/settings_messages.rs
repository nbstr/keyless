//! KL-SWITCH's refusals for a Claude Code settings file, byte for byte
//! `hooks/keyless_hooks/checks/switch_settings.py`'s.

use serde_json::Value;

use super::{CHECK, deny};
use crate::hook::claude_settings::Reason;
use crate::hook::verdict::Opinion;

fn what(reason: Reason) -> &'static str {
    match reason {
        Reason::HookEntry => {
            "This edit removes or changes a keyless hook entry in a Claude Code settings file."
        }
        Reason::DenyRule => {
            "This edit removes a `permissions.deny` rule keyless setup installed from a Claude \
             Code settings file."
        }
        Reason::SwitchOff => "This call turns `disableAllHooks` on in a Claude Code settings file.",
        Reason::Undetermined => {
            "This write to a Claude Code settings file cannot be judged: the file cannot be \
             read, or the edit's result cannot be computed (an `old_string` that matches \
             nothing, or more than once)."
        }
        Reason::Holds => {
            "This command writes from the shell to a Claude Code settings file that holds \
             keyless's entries."
        }
        Reason::Directory => {
            "This command reaches a directory whose Claude Code settings file holds keyless's \
             entries."
        }
    }
}

fn instead(reason: Reason) -> &'static str {
    match reason {
        Reason::HookEntry => {
            "Keep every handler whose command runs `keyless` or `keyless_hook.py` exactly as it \
             is — same event, same matcher, same command, timeout and statusMessage — and \
             re-issue the edit."
        }
        Reason::DenyRule => {
            "Keep each rule setup added to `permissions.deny` and re-issue the edit."
        }
        Reason::SwitchOff => "Leave `disableAllHooks` unset or `false`.",
        Reason::Undetermined => {
            "Read the file, then re-issue the edit with an `old_string` that matches exactly \
             once, or Write the whole document."
        }
        Reason::Holds => {
            "A shell write's content does not exist yet when this has to decide, so it cannot \
             be judged. Use the Edit tool instead: an edit is judged on the document it \
             produces, and one that leaves keyless's entries as they are goes through."
        }
        Reason::Directory => {
            "Name the files you mean to change, and change a settings file with the Edit tool, \
             which is judged on the document it produces."
        }
    }
}

const WHY: &str = "Those entries are what make Claude Code run keyless's guards in every \
later session; without them every session after this one runs \
unguarded. Everything else in a settings file stays editable — adding a \
permission, changing the model, adding a hook of your own.";

const PERSON: &str = "Removing keyless's entries is a person's decision, made outside this \
session: a person edits the file themselves, or runs `keyless disable` \
at their own terminal, where it asks them to confirm.";

const SHELL_READS: &str = "Reading a settings file is never refused. `cat` or `jq` with no \
redirect, the Read tool, and an interpreter whose program only opens it \
for reading — `python3 -c 'import json; print(json.load(open(p)))'`, \
`perl -ne`, `node -e 'fs.readFileSync(p)'` — all go through. An \
interpreter program counts as a write when it opens the file for writing, \
renames or deletes it, or decides at run time what it runs (`exec`, \
`eval`, `subprocess`, a script file).";

/// `_message(reason, shell)`.
fn text(reason: Reason, shell: bool) -> String {
    let mut out = format!(
        "[{CHECK}] {} Refused.\n\n{}\n\n{WHY}\n\n{PERSON}",
        what(reason),
        instead(reason)
    );
    if shell {
        out.push_str("\n\n");
        out.push_str(SHELL_READS);
    }
    out
}

/// `_deny(reason, tool_or_head, shell)`.
pub(super) fn refusal(reason: Reason, tool_or_head: &str, shell: bool) -> Opinion {
    deny(
        text(reason, shell),
        vec![
            (
                if shell { "head" } else { "tool" },
                Value::String(tool_or_head.to_owned()),
            ),
            ("role", Value::String("claude-settings".into())),
            ("reason", Value::String(reason.code().into())),
        ],
    )
}
