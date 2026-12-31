//! Other coding agents' credential files, at the home each agent's variable moved.
//!
//! [`super::defaults::PROTECTED`] names every file below at its default home
//! (`~/.codex/auth.json`, ...). An agent's own variable moves that home, and
//! then the same file sits somewhere no `~/` entry names; [`moved`] writes the
//! protected entries for it from [`Resolution`], which reads those variables by
//! the one rule both engines share. `hooks/keyless_hooks/agent_stores.py` is
//! this file in the other language, and the sources for every file are beside
//! its table there.

use crate::paths::{Located, Resolution};

use super::pyos;

/// Where each agent's credential files sit inside its home.
pub const AGENT_STORES: &[(&str, &[&str])] = &[
    ("codex_home", &["auth.json"]),
    (
        "gemini_dir",
        &[
            "oauth_creds.json",
            "gemini-credentials.json",
            "mcp-oauth-tokens.json",
            "a2a-oauth-tokens.json",
        ],
    ),
    (
        "copilot_home",
        &[
            "config.json",
            "providers.json",
            "mcp-oauth-config/*",
            "mcp-secrets/*",
        ],
    ),
    ("grok_home", &["auth.json", "mcp_credentials.json"]),
];

/// The home's resolved location and the variable that moves it.
fn home<'a>(resolved: &'a Resolution, name: &str) -> Option<(&'a Located, &'static str)> {
    match name {
        "codex_home" => Some((&resolved.codex_home, "CODEX_HOME")),
        "gemini_dir" => Some((&resolved.gemini_dir, "GEMINI_CLI_HOME")),
        "copilot_home" => Some((&resolved.copilot_home, "COPILOT_HOME")),
        "grok_home" => Some((&resolved.grok_home, "GROK_HOME")),
        _ => None,
    }
}

/// `text` as a glob that matches only itself: `*`, `?` and `[` each in a set
/// of its own, as Python's `glob.escape` writes them.
fn glob_escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '[') {
            out.push('[');
            out.push(c);
            out.push(']');
        } else {
            out.push(c);
        }
    }
    out
}

/// The [`AGENT_STORES`] files at each home its agent's variable moved, as
/// anchored patterns. A home at its default adds nothing: the `~/` entries in
/// the defaults already name it.
#[must_use]
pub fn moved(resolved: &Resolution) -> Vec<String> {
    let mut out = Vec::new();
    for (name, files) in AGENT_STORES {
        let Some((located, variable)) = home(resolved, name) else {
            continue;
        };
        if located.source != variable {
            continue;
        }
        let normal = pyos::normpath(&located.path.to_string_lossy());
        let escaped = glob_escaped(&normal);
        let base = escaped.trim_end_matches('/');
        out.extend(files.iter().map(|file| format!("{base}/{file}")));
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "agent_stores_tests.rs"]
mod tests;
