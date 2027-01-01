//! KL-VAULT: a vault CLI verb that prints a plaintext value is refused.
//!
//! This is the check that makes the pack store-agnostic: an agent that cannot
//! type the literal simply runs `op read`, `infisical secrets get` or `security
//! find-generic-password -w` and gets the same plaintext by another door. It
//! reads the SUBCOMMAND, never the binary, because every binary in the table
//! has a harmless sibling one word away; it anchors on the statement head, so
//! a verb named inside a commit message performs nothing; it matches the VERB
//! PATH and tests a row's flag condition against the raw arguments; and a help
//! invocation clears every row. This is `hooks/keyless_hooks/checks/vault_cli.py`,
//! where each of those disciplines is argued.

use serde_json::{Map, Value};

use super::table::Table;
use super::vendor_runner::{RECIPES, noted};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::Raised;
use crate::hook::shell::text::{py_space, py_strip};
use crate::hook::shell::{head_of, rest_after_head, statements};
use crate::hook::vaultscan::verb_path;
use crate::hook::verdict::Opinion;

pub const CHECK: &str = "KL-VAULT";

/// The KL-VAULT check.
///
/// # Errors
///
/// Where the table or the scan raises; see [`Table::vault`] and
/// [`super::scan_for`].
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    let table = Table::vault(&cfg.vault_verbs)?;
    let scan = super::scan_for(call, cfg)?;
    for act in &scan.acts {
        for row in table.rows_for(&act.head) {
            if !row.matches(&act.path, Some(&act.rest))? {
                continue;
            }
            let alternative = safe_alternative(row.alternative, cfg)?;
            let mut detail = Map::new();
            detail.insert("binary".into(), Value::String(act.head.clone()));
            detail.insert("pattern".into(), Value::String(row.pattern.to_owned()));
            return Ok(Some(Opinion::Deny {
                message: message(&act.head, &act.path, &alternative, &scan.note),
                detail,
            }));
        }
    }
    Ok(None)
}

/// `_safe_alternative`: the row's alternative, or `""` when it is empty, not a
/// string, or a verb KL-RUNNER refuses. A refusal that recommends a spawn with
/// no output protection is how an agent was walked from a blocked print verb
/// to a leak, and a user-configured row must not be able to say it.
fn safe_alternative(alternative: Option<&Value>, cfg: &Config) -> Result<String, Raised> {
    let Some(Value::String(alternative)) = alternative else {
        return Ok(String::new());
    };
    if py_strip(alternative).is_empty() {
        return Ok(String::new());
    }
    let mut runners: Option<Table<'_>> = None;
    for stmt in statements(alternative) {
        let head = head_of(stmt);
        if head.is_empty() {
            continue;
        }
        let table = match &mut runners {
            Some(t) => t,
            None => runners.insert(Table::runners(&cfg.vendor_runners)?),
        };
        let path = verb_path(rest_after_head(stmt));
        if table.hit(&head, &path)?.is_some_and(|p| !p.is_empty()) {
            return Ok(String::new());
        }
    }
    Ok(py_strip(alternative).to_owned())
}

/// The refusal. It shows the first two words of the verb path and never the
/// raw arguments: one row takes a secret as a POSITIONAL argument, `pass-cli
/// totp generate <base32-secret>`, so echoing what was typed would put the
/// credential in the transcript this check keeps it out of.
fn message(binary: &str, path: &str, alternative: &str, note: &str) -> String {
    let shown: Vec<&str> = path
        .split(py_space)
        .filter(|w| !w.is_empty())
        .take(2)
        .collect();
    let shown = shown.join(" ");
    let extra = if alternative.is_empty() {
        String::new()
    } else {
        format!(
            "The verb beside this one that answers the adjacent question and \
             prints no value:\n    {alternative}\n\n"
        )
    };
    format!(
        "[{CHECK}] `{binary} {shown}` prints a plaintext credential to stdout, which puts it in \
         this transcript, in the scrollback, and in any log that captures tool \
         output. Refused.\n\n\
         {note}{extra}{RECIPES}\n\n\
         There is no flag on this gate and no spelling of the print verb that \
         passes where its output can reach this transcript, and the store's own \
         runner is refused the same way; inside `keyless run --sealed` both run. \
         The person running this session can change the row this matched, which \
         is in `vault_verbs` in ~/.config/keyless/hooks.json, not writable from \
         inside a session. The `allowed` list in that file is FILE globs for the \
         protected-file gates and no row here reads it, so putting this command \
         there changes nothing.",
        note = noted(note)
    )
}
