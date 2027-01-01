//! Where Claude Code's settings files are: a settings basename in a `.claude`
//! directory at any depth, or one of the explicit paths — `$CLAUDE_CONFIG_DIR`'s,
//! `$KEYLESS_CLAUDE_DIR`'s, `~/.claude`'s and the one the setup receipt names —
//! each with the real path behind it. And the receipt's own deny rules.

use std::collections::BTreeSet;

use super::{CLAUDE_DIR, SETTINGS_BASENAMES};
use crate::hook::declarations::read_bounded;
use crate::hook::pyjson::{self, Dups, Json};
use crate::hook::pyos::{self, Host, basename, dirname, normpath, realpath};

fn lossy(path: &std::path::Path) -> String {
    pyos::lossy(path.as_os_str())
}

/// The receipt's `claude` slice, or `None` when there is none to read.
fn receipt_claude() -> Option<Json> {
    let receipt = crate::paths::resolve::Resolution::discover(None)
        .receipt
        .path;
    let text = read_bounded(&lossy(&receipt))?;
    let data = pyjson::parse(&text, Dups::LastWins, true)?;
    match data.get("claude") {
        Some(claude @ Json::Object(_)) => Some(claude.clone()),
        _ => None,
    }
}

/// `receipt_deny_rules`: the `permissions.deny` rules setup recorded adding.
#[must_use]
pub fn receipt_deny_rules() -> BTreeSet<String> {
    match receipt_claude().as_ref().and_then(|c| c.get("deny")) {
        Some(Json::Array(rules)) => rules
            .iter()
            .filter_map(|r| match r {
                Json::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => BTreeSet::new(),
    }
}

/// `explicit_paths`: settings paths that need not sit in a directory named
/// `.claude`, each with the real path behind it.
#[must_use]
pub fn explicit_paths(host: &Host) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for var in ["CLAUDE_CONFIG_DIR", "KEYLESS_CLAUDE_DIR"] {
        if let Some(base) = std::env::var_os(var).map(|v| pyos::lossy(&v))
            && !base.is_empty()
        {
            out.extend(SETTINGS_BASENAMES.iter().map(|n| pyos::join(&base, &[n])));
        }
    }
    if let Ok(home) = pyos::expanduser("~", host)
        && !home.is_empty()
        && home != "~"
    {
        out.extend(
            SETTINGS_BASENAMES
                .iter()
                .map(|n| pyos::join(&home, &[CLAUDE_DIR, n])),
        );
    }
    if let Some(Json::Str(recorded)) = receipt_claude().as_ref().and_then(|c| c.get("settings"))
        && !recorded.is_empty()
    {
        out.push(recorded.clone());
    }
    let mut forms: BTreeSet<String> = out.iter().map(|p| normpath(p)).collect();
    let real: Vec<String> = forms.iter().map(|p| realpath(p, host)).collect();
    forms.extend(real);
    forms.into_iter().collect()
}

/// `is_settings_path`: does this absolute path name a settings file Claude
/// Code reads?
#[must_use]
pub fn is_settings_path(path: &str, explicit: &[String], host: &Host) -> bool {
    if path.is_empty() {
        return false;
    }
    let path = normpath(path);
    if explicit.contains(&path) || explicit.contains(&realpath(&path, host)) {
        return true;
    }
    SETTINGS_BASENAMES.contains(&basename(&path)) && basename(&dirname(&path)) == CLAUDE_DIR
}

/// `looks_like_settings_path`: the same test on a candidate this process could
/// not resolve, judged on its spelling alone.
#[must_use]
pub fn looks_like_settings_path(candidate: &str) -> bool {
    let cleaned = pyos::strip(candidate)
        .trim_matches(['\'', '"'])
        .replace('\\', "");
    let parts: Vec<&str> = cleaned.split('/').collect();
    let n = parts.len();
    n >= 2
        && parts
            .get(n - 1)
            .is_some_and(|p| SETTINGS_BASENAMES.contains(p))
        && parts.get(n - 2) == Some(&CLAUDE_DIR)
}
