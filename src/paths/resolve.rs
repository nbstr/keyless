//! Where every file of this tool lives, decided in one place.
//!
//! Setup, `disable` and `enable`, `doctor`, the Rust hook engine and the Python
//! hook engine each need the same handful of paths, and while each resolved
//! them on its own they disagreed: setup wrote the guards' switch under
//! `$XDG_CONFIG_HOME` and both engines read it from `~/.config`, so on a
//! machine that sets `XDG_CONFIG_HOME` the switch did nothing (#142); setup
//! installed into `~/.claude` while Claude Code read `$CLAUDE_CONFIG_DIR`
//! (#132). This function is the rule now, and `hooks/keyless_hooks/paths.py`
//! is the same rule in the other language. Neither can drift from the other
//! unnoticed, because both are held to one table of cases,
//! `hooks/tests/paths_resolver.json`, by `resolver_table` here and by
//! `hooks/tests/test_paths.py` there.
//!
//! # The rule
//!
//! Every variable is read the same way: set and non-empty, or as good as unset.
//!
//! | path | first that is set |
//! | --- | --- |
//! | home | `HOME`, trailing `/` dropped; the password database; `.` |
//! | config home | `XDG_CONFIG_HOME` when absolute; `<home>/.config` |
//! | state home | `XDG_STATE_HOME` when absolute; `<home>/.local/state` |
//! | config | `KEYLESS_CONFIG`; `<config home>/keyless/config.json` |
//! | audit | `KEYLESS_AUDIT`; `<state home>/keyless/audit.jsonl` |
//! | receipt | `KEYLESS_RECEIPT`; `<state home>/keyless/setup-receipt.json` |
//! | hooks config | `KEYLESS_HOOKS_CONFIG`; `<config home>/keyless/hooks.json` |
//! | hooks state | `KEYLESS_HOOKS_STATE`; `<state home>/keyless` |
//! | agent directory | `--claude-dir`; `KEYLESS_CLAUDE_DIR`; `CLAUDE_CONFIG_DIR`; `<home>/.claude` |
//! | Codex home | `CODEX_HOME`; `<home>/.codex` |
//! | Gemini directory | `GEMINI_CLI_HOME/.gemini`; `<home>/.gemini` |
//! | Copilot home | `COPILOT_HOME`; `<home>/.copilot` |
//! | Grok home | `GROK_HOME`; `<home>/.grok` |
//!
//! The last four are other coding agents' homes, each moved by that agent's
//! own variable. They are not this tool's files: the hook protects the
//! credential files inside them (`crate::hook::agent_stores`), and it needs a
//! moved home to know where those files went.
//!
//! A relative `XDG_*` value is ignored, as the XDG Base Directory
//! specification requires: a relative base resolves against whatever directory
//! the reader happens to stand in, so setup and a hook would read two files.
//! An explicit override (`KEYLESS_*`, `CLAUDE_CONFIG_DIR`, the flag) is taken
//! as written, because it names a file or directory on purpose.
//!
//! `CLAUDE_CONFIG_DIR` is Claude Code's own: "Override the configuration
//! directory (default: `~/.claude`). All settings, session history, and plugins
//! are stored under this path"
//! (<https://code.claude.com/docs/en/env-vars>). `KEYLESS_CLAUDE_DIR` and the
//! flag rank above it because they say where THIS install is meant to go.
//!
//! Every answer carries the name of what chose it, so `doctor` can say why a
//! path is where it is.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use crate::NAME;

/// One resolved path and what chose it: a variable's name, `--claude-dir`,
/// `HOME`, `passwd` or `cwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub path: PathBuf,
    pub source: String,
}

impl Located {
    fn new(path: PathBuf, source: &str) -> Self {
        Located {
            path,
            source: source.to_owned(),
        }
    }
}

/// Every path, resolved once from one environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub home: Located,
    pub config_home: Located,
    pub state_home: Located,
    pub config: Located,
    pub audit: Located,
    pub receipt: Located,
    pub hooks_config: Located,
    pub hooks_state: Located,
    pub claude_dir: Located,
    pub codex_home: Located,
    pub gemini_dir: Located,
    pub copilot_home: Located,
    pub grok_home: Located,
}

/// The variables the rule reads, in the order the table above names them.
pub const VARIABLES: [&str; 14] = [
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "KEYLESS_CONFIG",
    "KEYLESS_AUDIT",
    "KEYLESS_RECEIPT",
    "KEYLESS_HOOKS_CONFIG",
    "KEYLESS_HOOKS_STATE",
    "KEYLESS_CLAUDE_DIR",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "COPILOT_HOME",
    "GROK_HOME",
];

/// The flag that names the agent directory, as a source.
pub const CLAUDE_DIR_FLAG: &str = "--claude-dir";

fn set(value: Option<OsString>) -> Option<OsString> {
    value.filter(|v| !v.is_empty())
}

/// `HOME` with trailing separators dropped, `/` when nothing else is left.
fn trimmed_home(raw: &OsStr) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes.get(end - 1) == Some(&b'/') {
        end -= 1;
    }
    match bytes.get(..end) {
        Some(kept) if !kept.is_empty() => PathBuf::from(OsStr::from_bytes(kept)),
        _ => PathBuf::from("/"),
    }
}

/// The calling user's home directory from the password database.
#[must_use]
pub fn passwd_home() -> Option<PathBuf> {
    match nix::unistd::User::from_uid(nix::unistd::getuid()) {
        Ok(Some(user)) => {
            let dir = user.dir.into_os_string().into_vec();
            (!dir.is_empty()).then(|| PathBuf::from(OsString::from_vec(dir)))
        }
        _ => None,
    }
}

impl Resolution {
    /// Resolve from this process's environment and the password database.
    #[must_use]
    pub fn discover(claude_dir_flag: Option<&Path>) -> Self {
        Self::from_lookup(|name| std::env::var_os(name), passwd_home, claude_dir_flag)
    }

    /// Resolve from an environment `lookup` and a password-database `passwd`,
    /// so a test supplies both.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
        passwd: impl FnOnce() -> Option<PathBuf>,
        claude_dir_flag: Option<&Path>,
    ) -> Self {
        let var = |name: &str| set(lookup(name));
        let home = match var("HOME") {
            Some(raw) => Located::new(trimmed_home(&raw), "HOME"),
            None => match passwd() {
                Some(dir) => Located::new(dir, "passwd"),
                None => Located::new(PathBuf::from("."), "cwd"),
            },
        };
        let base = |name: &str, fallback: &[&str]| match var(name) {
            Some(dir) if Path::new(&dir).is_absolute() => Located::new(PathBuf::from(dir), name),
            _ => {
                let mut path = home.path.clone();
                path.extend(fallback);
                Located::new(path, &home.source)
            }
        };
        let config_home = base("XDG_CONFIG_HOME", &[".config"]);
        let state_home = base("XDG_STATE_HOME", &[".local", "state"]);
        let file = |name: &str, under: &Located, tail: &[&str]| match var(name) {
            Some(path) => Located::new(PathBuf::from(path), name),
            None => {
                let mut path = under.path.join(NAME);
                path.extend(tail);
                Located::new(path, &under.source)
            }
        };
        let claude_dir = match claude_dir_flag {
            Some(dir) => Located::new(dir.to_path_buf(), CLAUDE_DIR_FLAG),
            None => match (var("KEYLESS_CLAUDE_DIR"), var("CLAUDE_CONFIG_DIR")) {
                (Some(dir), _) => Located::new(PathBuf::from(dir), "KEYLESS_CLAUDE_DIR"),
                (None, Some(dir)) => Located::new(PathBuf::from(dir), "CLAUDE_CONFIG_DIR"),
                (None, None) => Located::new(home.path.join(".claude"), &home.source),
            },
        };
        // `<$name>/<inside>` when the agent's variable is set, else `<home>/<default>`.
        let agent = |name: &str, inside: &str, default: &str| match var(name) {
            Some(dir) if inside.is_empty() => Located::new(PathBuf::from(dir), name),
            Some(dir) => Located::new(PathBuf::from(dir).join(inside), name),
            None => Located::new(home.path.join(default), &home.source),
        };
        Resolution {
            codex_home: agent("CODEX_HOME", "", ".codex"),
            gemini_dir: agent("GEMINI_CLI_HOME", ".gemini", ".gemini"),
            copilot_home: agent("COPILOT_HOME", "", ".copilot"),
            grok_home: agent("GROK_HOME", "", ".grok"),
            config: file("KEYLESS_CONFIG", &config_home, &["config.json"]),
            audit: file("KEYLESS_AUDIT", &state_home, &["audit.jsonl"]),
            receipt: file("KEYLESS_RECEIPT", &state_home, &["setup-receipt.json"]),
            hooks_config: file("KEYLESS_HOOKS_CONFIG", &config_home, &["hooks.json"]),
            hooks_state: file("KEYLESS_HOOKS_STATE", &state_home, &[]),
            claude_dir,
            home,
            config_home,
            state_home,
        }
    }

    /// Every resolved path by the name `hooks/tests/paths_resolver.json` uses.
    #[must_use]
    pub fn named(&self) -> [(&'static str, &Located); 13] {
        [
            ("home", &self.home),
            ("config_home", &self.config_home),
            ("state_home", &self.state_home),
            ("config", &self.config),
            ("audit", &self.audit),
            ("receipt", &self.receipt),
            ("hooks_config", &self.hooks_config),
            ("hooks_state", &self.hooks_state),
            ("claude_dir", &self.claude_dir),
            ("codex_home", &self.codex_home),
            ("gemini_dir", &self.gemini_dir),
            ("copilot_home", &self.copilot_home),
            ("grok_home", &self.grok_home),
        ]
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
#[path = "resolve_tests.rs"]
mod tests;
