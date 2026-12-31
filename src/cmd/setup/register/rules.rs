//! The permission rules setup adds to a settings file, and their merge.
//!
//! A permission rule holds when a hook does not run at all, so the deny list
//! is the guards' floor for the credential stores no agent ever needs to read.

use super::json::Json;

/// The `permissions.allow` rules setup adds: the verbs that only report. None
/// runs a command the caller chose and none can print a value. `keyless run`
/// is deliberately absent, because `Bash(keyless run:*)` approves whatever
/// follows the `--`.
pub(crate) const ALLOW: [&str; 4] = [
    "Bash(keyless items:*)",
    "Bash(keyless fields:*)",
    "Bash(keyless doctor:*)",
    "Bash(keyless --version)",
];

/// The `permissions.deny` rules setup adds: opaque credential stores, whose
/// names are worthless to an agent. A permission rule holds when a hook does
/// not run at all. `.env` and its kind are absent on purpose: a permission
/// deny pre-empts the hook's names-only view of them.
pub(crate) const DENY: [&str; 8] = [
    "Read(**/.ssh/id_*)",
    "Read(**/.aws/credentials)",
    "Read(**/.claude.json)",
    "Read(**/.cckeys.json)",
    "Read(**/.infisical/.token)",
    "Read(**/.config/gh/hosts.yml)",
    "Read(**/.docker/config.json)",
    "Read(**/.gnupg/*.key)",
];

/// Add the `permissions.<verdict>` rules, and return the new record of them.
///
/// A rule already in the file is left out of the record unless it was already
/// in it: a rule the person wrote first stays theirs, which is why uninstall
/// cannot take it away.
pub(crate) fn add_rules(
    out: &mut Json,
    verdict: &str,
    rules: &[&str],
    known: &[String],
    restore: bool,
    changes: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    let had_permissions = out.get("permissions").is_some();
    if !had_permissions {
        out.set("permissions", Json::object());
    }
    let Some(permissions @ Json::Object(_)) = out.get_mut("permissions") else {
        return Err("`permissions` in the settings file is not an object".into());
    };
    let had_list = permissions.get(verdict).is_some();
    if !had_list {
        permissions.set(verdict, Json::Array(Vec::new()));
    }
    let Some(Json::Array(list)) = permissions.get_mut(verdict) else {
        return Err(format!("`permissions.{verdict}` is not a list"));
    };
    let mut added = Vec::new();
    let mut skipped = 0;
    for rule in rules {
        if list.iter().any(|present| present.as_str() == Some(rule)) {
            continue;
        }
        if known.iter().any(|recorded| recorded == rule) && !restore {
            skipped += 1;
            continue;
        }
        list.push(Json::String((*rule).to_owned()));
        added.push((*rule).to_owned());
    }
    if !added.is_empty() {
        changes.push(format!(
            "added {} permission {verdict} rule(s)",
            added.len()
        ));
    }
    if skipped > 0 {
        notes.push(format!(
            "left alone: {skipped} permission {verdict} rule(s) you removed. `{} setup \
             --restore` puts them back",
            crate::NAME
        ));
    }
    if !had_list && list.is_empty() {
        permissions.remove(verdict);
    }
    if !had_permissions && permissions.is_empty_container() {
        out.remove("permissions");
    }
    let mut record = known.to_vec();
    record.extend(added.into_iter().filter(|rule| !known.contains(rule)));
    Ok(record)
}
