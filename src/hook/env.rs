//! What the engine reads from its environment, read once.
//!
//! Every variable here is read the way the Python engine reads it, because the
//! same settings file sets them for both: a switch is on only when it is exactly
//! `1`, and an override that is set but empty counts as unset.
//!
//! Where the engine's own files are — the person's `hooks.json` and the
//! decision log — is not decided here. It is [`crate::paths::resolve`], the one
//! rule setup, `disable` and `doctor` use too, so the switch `keyless disable`
//! writes is the file this engine reads, `$XDG_CONFIG_HOME` or not.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use crate::paths::{Resolution, resolve};

/// Turns the engine off for the session: `KEYLESS_HOOKS_DISABLE=1`.
pub const DISABLE: &str = "KEYLESS_HOOKS_DISABLE";
/// Record-only mode for the session: `KEYLESS_HOOKS_OBSERVE=1`.
pub const OBSERVE: &str = "KEYLESS_HOOKS_OBSERVE";
/// The person's override file, instead of the resolved `hooks.json`.
pub const CONFIG: &str = "KEYLESS_HOOKS_CONFIG";
/// The state directory, instead of the resolved `<state home>/keyless`.
pub const STATE: &str = "KEYLESS_HOOKS_STATE";

/// The engine's inputs from the process environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Env {
    pub disable: bool,
    pub observe: bool,
    /// `~`, resolved as Python's `os.path.expanduser("~")` resolves it. What a
    /// check expands a `~` in a command against, which is a different question
    /// from where this tool keeps its own files.
    pub home: PathBuf,
    /// `HOME` exactly as set, `None` when unset: the ported path functions
    /// read it raw where the Python engine does.
    pub home_var: Option<OsString>,
    /// Every one of this tool's paths, by the one rule.
    pub paths: Resolution,
}

/// `~` the way `posixpath.expanduser` reads it: `HOME` when it is set, even
/// empty, with trailing slashes dropped and `/` for what is left empty; else
/// the password database; else `~` itself.
fn expand_home(home: Option<OsString>) -> PathBuf {
    let raw = match home {
        Some(home) => home.into_vec(),
        None => match nix::unistd::User::from_uid(nix::unistd::getuid()) {
            Ok(Some(user)) => user.dir.into_os_string().into_vec(),
            _ => return PathBuf::from("~"),
        },
    };
    let mut end = raw.len();
    while end > 0 && raw.get(end - 1) == Some(&b'/') {
        end -= 1;
    }
    match raw.get(..end) {
        Some(trimmed) if !trimmed.is_empty() => PathBuf::from(OsStr::from_bytes(trimmed)),
        _ => PathBuf::from("/"),
    }
}

impl Env {
    /// Read the process environment.
    #[must_use]
    pub fn from_process() -> Self {
        Self::from_lookup(|name| std::env::var_os(name))
    }

    /// Read an environment through `lookup`, so a test supplies one.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
        let one = |name: &str| lookup(name).is_some_and(|v| v.as_bytes() == b"1");
        Env {
            disable: one(DISABLE),
            observe: one(OBSERVE),
            home: expand_home(lookup("HOME")),
            home_var: lookup("HOME"),
            paths: Resolution::from_lookup(&lookup, resolve::passwd_home, None),
        }
    }

    /// The person's override file.
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.paths.hooks_config.path.clone()
    }

    /// The decision log, `hook-decisions.jsonl` in the state directory.
    #[must_use]
    pub fn log_path(&self) -> PathBuf {
        self.paths.hooks_state.path.join("hook-decisions.jsonl")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::Env;

    fn env(pairs: &[(&str, &str)]) -> Env {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        Env::from_lookup(|name| map.get(name).cloned())
    }

    #[test]
    fn a_switch_is_on_only_at_exactly_one() {
        assert!(env(&[("KEYLESS_HOOKS_DISABLE", "1"), ("HOME", "/h")]).disable);
        for off in ["0", "true", "yes", "", " 1"] {
            assert!(!env(&[("KEYLESS_HOOKS_DISABLE", off), ("HOME", "/h")]).disable);
            assert!(!env(&[("KEYLESS_HOOKS_OBSERVE", off), ("HOME", "/h")]).observe);
        }
        assert!(env(&[("KEYLESS_HOOKS_OBSERVE", "1"), ("HOME", "/h")]).observe);
    }

    #[test]
    fn the_paths_are_the_python_engines() {
        let e = env(&[("HOME", "/h/")]);
        assert_eq!(
            e.config_path(),
            PathBuf::from("/h/.config/keyless/hooks.json")
        );
        assert_eq!(
            e.log_path(),
            PathBuf::from("/h/.local/state/keyless/hook-decisions.jsonl")
        );
        let e = env(&[
            ("HOME", "/h"),
            ("XDG_STATE_HOME", "/x"),
            ("XDG_CONFIG_HOME", "/c"),
        ]);
        assert_eq!(
            e.log_path(),
            PathBuf::from("/x/keyless/hook-decisions.jsonl")
        );
        // Where `keyless disable` writes the switch, by the same rule (#142).
        assert_eq!(e.config_path(), PathBuf::from("/c/keyless/hooks.json"));
        let e = env(&[
            ("HOME", "/h"),
            ("KEYLESS_HOOKS_STATE", "/s"),
            ("KEYLESS_HOOKS_CONFIG", "/c.json"),
        ]);
        assert_eq!(e.log_path(), PathBuf::from("/s/hook-decisions.jsonl"));
        assert_eq!(e.config_path(), PathBuf::from("/c.json"));
    }

    #[test]
    fn an_empty_override_counts_as_unset() {
        let e = env(&[
            ("HOME", "/h"),
            ("KEYLESS_HOOKS_STATE", ""),
            ("KEYLESS_HOOKS_CONFIG", ""),
            ("XDG_STATE_HOME", ""),
        ]);
        assert_eq!(
            e.log_path(),
            PathBuf::from("/h/.local/state/keyless/hook-decisions.jsonl")
        );
        assert_eq!(
            e.config_path(),
            PathBuf::from("/h/.config/keyless/hooks.json")
        );
    }

    #[test]
    fn home_reads_as_python_expanduser_reads_it() {
        assert_eq!(env(&[("HOME", "")]).home, PathBuf::from("/"));
        assert_eq!(env(&[("HOME", "///")]).home, PathBuf::from("/"));
        assert_eq!(env(&[("HOME", "/a/b//")]).home, PathBuf::from("/a/b"));
    }
}
