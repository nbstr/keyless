//! Which of the pack's own files a path names. Two roles, because they are
//! refused on different terms: `hooks.json` and `.keyless-hooks.json` configure
//! the guards; `config.json` declares credential coordinates.

use std::collections::BTreeSet;

use super::PROJECT_GUARD_BASENAME;
use crate::hook::pyos::{self, Host, Raised, basename, normpath};
use crate::hook::secretpaths::{expansions, resolve};
use crate::hook::shell::text::py_strip;

const HOOKS_BASENAME: &str = "hooks.json";
const CONFIG_BASENAME: &str = "config.json";

/// Which of the pack's own files a path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Guard,
    Declarations,
}

impl Role {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Role::Guard => "guard-config",
            Role::Declarations => "declarations",
        }
    }
}

fn env_set(name: &str) -> Option<String> {
    std::env::var_os(name)
        .map(|v| pyos::lossy(&v))
        .filter(|v| !v.is_empty())
}

/// `_guard_target_sets`: (guard-config paths, declarations paths), the second
/// with the first subtracted, so a path answering to both is the guard config.
pub(super) fn guard_target_sets(host: &Host) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut guard = BTreeSet::new();
    let mut declared = BTreeSet::new();
    let home = pyos::expanduser("~", host).unwrap_or_else(|_| "~".to_owned());
    let mut add = |base: &str| {
        guard.insert(normpath(&pyos::join(base, &[HOOKS_BASENAME])));
        declared.insert(normpath(&pyos::join(base, &[CONFIG_BASENAME])));
    };
    if !home.is_empty() {
        add(&pyos::join(&home, &[".config", "keyless"]));
    }
    if let Some(xdg) = env_set("XDG_CONFIG_HOME") {
        add(&pyos::join(&xdg, &["keyless"]));
    }
    if let Some(hooks) = env_set("KEYLESS_HOOKS_CONFIG") {
        guard.insert(normpath(&hooks));
    }
    if let Some(config) = env_set("KEYLESS_CONFIG") {
        declared.insert(normpath(&config));
    }
    let declared = declared.difference(&guard).cloned().collect();
    (guard, declared)
}

/// `_guard_targets`: every literal path any of the pack's own files could
/// resolve to.
pub(super) fn guard_targets(host: &Host) -> BTreeSet<String> {
    let (mut guard, declared) = guard_target_sets(host);
    guard.extend(declared);
    guard
}

/// `_guard_role`: which of the pack's files a candidate names, or `None`.
pub(super) fn guard_role(
    candidate: &str,
    cwd: &str,
    guard: &BTreeSet<String>,
    declared: &BTreeSet<String>,
    host: &Host,
) -> Result<Option<Role>, Raised> {
    if candidate.is_empty() {
        return Ok(None);
    }
    let stripped = py_strip(candidate).trim_matches(['\'', '"']);
    if stripped.is_empty() {
        return Ok(None);
    }
    if basename(stripped) == PROJECT_GUARD_BASENAME {
        return Ok(Some(Role::Guard));
    }
    let mut forms: BTreeSet<String> = expansions(candidate, cwd, true, host)?
        .iter()
        .map(|f| normpath(f))
        .collect();
    if let Some(resolved) = resolve(candidate, cwd, host)? {
        forms.insert(normpath(&resolved));
    }
    if forms.iter().any(|f| guard.contains(f)) {
        return Ok(Some(Role::Guard));
    }
    if forms.iter().any(|f| declared.contains(f)) {
        return Ok(Some(Role::Declarations));
    }
    Ok(None)
}

/// `_is_guard_path`: does this candidate name one of the given files? Never
/// the declarations allowance, which only a tool write's content can earn.
pub(super) fn is_guard_path(
    candidate: &str,
    cwd: &str,
    targets: &BTreeSet<String>,
    host: &Host,
) -> Result<bool, Raised> {
    Ok(guard_role(candidate, cwd, targets, &BTreeSet::new(), host)?.is_some())
}
