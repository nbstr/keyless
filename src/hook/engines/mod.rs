//! Which engine answers a tool call, until the Rust engine is the only one.
//!
//! The person's `hooks.json` names it with its `engine` key:
//!
//! | `engine` | What answers |
//! | --- | --- |
//! | `"python"` | The Python engine, run as a child process |
//! | `"shadow"` | The Python engine; the Rust engine runs beside it and every disagreement is logged ([`shadow`]) |
//! | `"rust"` | The Rust engine, in this process |
//! | absent, or anything else | [`DEFAULT`] |
//!
//! Only the person's file is read. A project's `.keyless-hooks.json` is in
//! every checkout of its repository, and the person running the session decides
//! which engine guards it, as they decide whether the guards are on at all.
//!
//! When the mode asks for the Python engine and none is found, the Rust engine
//! decides. A missing engine never leaves a call unguarded; a crash still does,
//! which is the failure ADR 0006 leaves open on purpose.
//!
//! # Where the Python engine is
//!
//! Only `hooks/keyless_engine.py`, under, in order:
//!
//! 1. `KEYLESS_PACK_DIR`, when it is an absolute path;
//! 2. the `pack_dir` the setup receipt records, when it is an absolute path.
//!
//! Nothing else. Not `keyless_hook.py`: that file is the stub that executes
//! `keyless hook`, and running it from here would loop stub, binary, stub until
//! the agent's timeout. Not the working directory, and not a guess at where a
//! checkout might be: the call's directory is the session's project, and a
//! project that holds a `hooks/keyless_engine.py` must not get to decide.

pub mod compare;
pub mod discover;
pub mod python;
pub mod row;
pub mod shadow;
pub mod shadowlog;
pub mod status;

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::env::Env;

pub use discover::{Discovery, Found, Source, discover, discover_for_process};

/// The key in the person's `hooks.json`.
pub const KEY: &str = "engine";

/// The engine file, under a pack directory.
pub const ENGINE_FILE: [&str; 2] = ["hooks", "keyless_engine.py"];

/// The variable naming the directory that holds `hooks/`. The same variable,
/// with the same meaning, that setup's `packaged` reads.
pub const PACK_DIR_ENV: &str = "KEYLESS_PACK_DIR";

/// The setup receipt's key for the directory that holds `hooks/`.
pub const RECEIPT_KEY: &str = "pack_dir";

/// What answers a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Python,
    Shadow,
    Rust,
}

/// The mode when `hooks.json` names none. It becomes [`Mode::Rust`] at the
/// flip, not before.
pub const DEFAULT: Mode = Mode::Python;

impl Mode {
    /// The word `hooks.json` spells it with.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Python => "python",
            Mode::Shadow => "shadow",
            Mode::Rust => "rust",
        }
    }

    /// The mode a word names, exactly.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "python" => Some(Mode::Python),
            "shadow" => Some(Mode::Shadow),
            "rust" => Some(Mode::Rust),
            _ => None,
        }
    }
}

/// What the person's `hooks.json` says about the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Configured {
    /// No file, no key, or a file that does not parse.
    Unset,
    /// One of the three words.
    Set(Mode),
    /// A key holding something else, which leaves [`DEFAULT`] standing. At most
    /// 40 characters of it, for `doctor` to name.
    Unrecognized(String),
}

impl Configured {
    /// The mode it selects.
    #[must_use]
    pub fn mode(&self) -> Mode {
        match self {
            Configured::Set(mode) => *mode,
            Configured::Unset | Configured::Unrecognized(_) => DEFAULT,
        }
    }
}

/// The `engine` key of the person's file at `path`.
#[must_use]
pub fn configured_at(path: &Path) -> Configured {
    let Ok(bytes) = std::fs::read(path) else {
        return Configured::Unset;
    };
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(&bytes) else {
        return Configured::Unset;
    };
    match object.get(KEY) {
        None => Configured::Unset,
        Some(Value::String(word)) => Mode::from_word(word).map_or_else(
            || Configured::Unrecognized(word.chars().take(40).collect()),
            Configured::Set,
        ),
        Some(other) => Configured::Unrecognized(other.to_string().chars().take(40).collect()),
    }
}

/// The `engine` key of the person's `hooks.json`, by the one path rule.
#[must_use]
pub fn configured(env: &Env) -> Configured {
    configured_at(&env.config_path())
}

/// What a call runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    Rust,
    Python(PathBuf),
    Shadow(PathBuf),
}

/// The plan for `mode` given what discovery found. A mode that needs the
/// Python engine and has none is the Rust engine.
#[must_use]
pub fn plan(mode: Mode, found: Option<&Found>) -> Plan {
    match (mode, found) {
        (Mode::Rust, _) | (_, None) => Plan::Rust,
        (Mode::Python, Some(found)) => Plan::Python(found.path.clone()),
        (Mode::Shadow, Some(found)) => Plan::Shadow(found.path.clone()),
    }
}

/// The plan for this process. The search runs only for a mode that needs it.
#[must_use]
pub fn plan_for_process(env: &Env) -> Plan {
    let mode = configured(env).mode();
    if mode == Mode::Rust {
        return Plan::Rust;
    }
    plan(mode, discover_for_process(env).found.as_ref())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
#[path = "shadow_tests.rs"]
mod shadow_tests;
