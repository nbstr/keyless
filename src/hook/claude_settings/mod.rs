//! Would this write leave a Claude Code settings file holding less of keyless?
//!
//! keyless holds three things in a settings file, each what keeps the guards
//! armed for every LATER session: a hook entry (a handler whose command names
//! `keyless` or `keyless_hook.py`, identified by its event, its group's other
//! fields and every field of the handler), a `permissions.deny` rule the setup
//! receipt records, and the switch `disableAllHooks`. A document Claude Code
//! will not load holds nothing. This is `hooks/keyless_hooks/claude_settings.py`,
//! where each rule is argued; nothing read here reaches a caller but booleans
//! and the reason codes below.

mod paths;
mod shlex;

pub use paths::{explicit_paths, is_settings_path, looks_like_settings_path, receipt_deny_rules};

use std::collections::{BTreeSet, HashMap};

use super::pyjson::{self, Dups, Json};
use super::pyos::{self, basename};

/// The basenames Claude Code reads settings from.
pub const SETTINGS_BASENAMES: &[&str] = &["settings.json", "settings.local.json"];

const CLAUDE_DIR: &str = ".claude";
const KEYLESS_PROGRAMS: &[&str] = &["keyless", "keyless_hook.py"];
const SWITCH_KEY: &str = "disableAllHooks";

/// Why a write is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    HookEntry,
    DenyRule,
    SwitchOff,
    Undetermined,
    /// A shell write to a file that holds keyless's entries.
    Holds,
    /// A statement reaching a directory whose settings file holds them.
    Directory,
}

impl Reason {
    /// The code a decision row carries.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Reason::HookEntry => "hook-entry",
            Reason::DenyRule => "deny-rule",
            Reason::SwitchOff => "switch-off",
            Reason::Undetermined => "undetermined",
            Reason::Holds => "holds",
            Reason::Directory => "directory",
        }
    }
}

/// `_object`: the document as Claude Code would load it, or empty when it
/// would not.
fn object(text: &str) -> Json {
    if text.is_empty() {
        return Json::Object(Vec::new());
    }
    match pyjson::parse(text, Dups::LastWins, false) {
        Some(doc @ Json::Object(_)) => doc,
        _ => Json::Object(Vec::new()),
    }
}

fn is_keyless_handler(handler: &Json) -> bool {
    let Json::Object(_) = handler else {
        return false;
    };
    let Some(Json::Str(command)) = handler.get("command") else {
        return false;
    };
    let words = shlex::split(command).unwrap_or_else(|| {
        command
            .split(pyos::is_space)
            .filter(|w| !w.is_empty())
            .map(str::to_owned)
            .collect()
    });
    words
        .iter()
        .any(|w| KEYLESS_PROGRAMS.contains(&basename(w)))
}

/// `_hook_entries`: a multiset of every keyless handler, keyed by event, its
/// group's other fields and the handler itself.
fn hook_entries(doc: &Json) -> HashMap<(String, String, String), usize> {
    let mut out = HashMap::new();
    let Some(Json::Object(hooks)) = doc.get("hooks") else {
        return out;
    };
    for (event, groups) in hooks {
        let Json::Array(groups) = groups else {
            continue;
        };
        for group in groups {
            let Json::Object(fields) = group else {
                continue;
            };
            let Some(Json::Array(handlers)) = group.get("hooks") else {
                continue;
            };
            let scope = Json::Object(
                fields
                    .iter()
                    .filter(|(k, _)| k != "hooks")
                    .cloned()
                    .collect(),
            )
            .canonical();
            for handler in handlers.iter().filter(|h| is_keyless_handler(h)) {
                *out.entry((event.clone(), scope.clone(), handler.canonical()))
                    .or_default() += 1;
            }
        }
    }
    out
}

fn deny_rules(doc: &Json, recorded: &BTreeSet<String>) -> BTreeSet<String> {
    let Some(perms @ Json::Object(_)) = doc.get("permissions") else {
        return BTreeSet::new();
    };
    let Some(Json::Array(deny)) = perms.get("deny") else {
        return BTreeSet::new();
    };
    deny.iter()
        .filter_map(|r| match r {
            Json::Str(s) if recorded.contains(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// `judge`: the reason this write is refused, or `None` when it keeps all of
/// keyless. `before` is `""` for a file that does not exist yet.
#[must_use]
pub fn judge(before_text: &str, after_text: &str, recorded: &BTreeSet<String>) -> Option<Reason> {
    let (before, after) = (object(before_text), object(after_text));
    let kept = hook_entries(&after);
    if hook_entries(&before)
        .iter()
        .any(|(key, n)| kept.get(key).copied().unwrap_or(0) < *n)
    {
        return Some(Reason::HookEntry);
    }
    if !deny_rules(&before, recorded).is_subset(&deny_rules(&after, recorded)) {
        return Some(Reason::DenyRule);
    }
    let canonical = |v: Option<&Json>| v.map_or_else(|| "null".to_owned(), Json::canonical);
    let value = after.get(SWITCH_KEY);
    let off = matches!(value, None | Some(Json::Null | Json::Bool(false)));
    if !off && canonical(value) != canonical(before.get(SWITCH_KEY)) {
        return Some(Reason::SwitchOff);
    }
    None
}

/// `holds_keyless`: does this document hold a hook entry or a recorded deny
/// rule that a shell write could take away?
#[must_use]
pub fn holds_keyless(text: &str, recorded: &BTreeSet<String>) -> bool {
    let doc = object(text);
    !hook_entries(&doc).is_empty() || !deny_rules(&doc, recorded).is_empty()
}

/// `names_switch`: does this text spell `disableAllHooks`, quotes and
/// backslashes aside?
#[must_use]
pub fn names_switch(text: &str) -> bool {
    text.replace(['\'', '"', '\\'], "").contains(SWITCH_KEY)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
#[path = "tests.rs"]
mod tests;
