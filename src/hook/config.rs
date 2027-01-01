//! The rule lists: the compiled-in defaults, the person's overrides on top, and
//! a project's overrides on top of those.
//!
//! Two files are read, later winning, with the Python engine's schema and merge
//! rules exactly:
//!
//! ```text
//! ~/.config/keyless/hooks.json   (or $KEYLESS_HOOKS_CONFIG)   the person's
//! <cwd>/.keyless-hooks.json                                   the project's
//! ```
//!
//! For each list, `<key>` replaces it and `<key>_add` extends it; an entry that
//! is neither a string nor a list is dropped. The project file's keys replace
//! the person's file's keys of the same name, wholesale, before any list is
//! merged, so a project `protected_add` replaces a personal one rather than
//! adding to it. The project file cannot set `enabled` or `observe`: a file
//! every agent that checks out the repository reads does not get to switch the
//! guards off for the person running the session.
//!
//! Both files fail open. A file that is absent is nothing; a file that does not
//! read or does not parse leaves the defaults standing, never turns anything
//! off, and is named in [`Config::errors`].

use std::path::Path;

use serde_json::{Map, Value};

use super::agent_stores;
use super::defaults;
use super::env::Env;

/// The project's override file, at the root of the call's working directory.
pub const PROJECT_FILE: &str = ".keyless-hooks.json";

/// The rule lists every check reads, and the two switches.
///
/// A list entry is a JSON string or a JSON list, as the file wrote it; each
/// check family reads the shape its list holds and skips any other.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub protected: Vec<Value>,
    pub allowed: Vec<Value>,
    pub non_readers: Vec<Value>,
    pub interpreters: Vec<Value>,
    pub pattern_tools: Vec<Value>,
    pub pattern_subcommands: Vec<Value>,
    pub vault_verbs: Vec<Value>,
    pub vendor_runners: Vec<Value>,
    pub secret_segments: Vec<Value>,
    /// Not overridable, in either engine.
    pub secret_pairs: &'static [(&'static str, &'static str)],
    pub enabled: bool,
    pub observe: bool,
    /// One line per file that was there and could not be used. Never a value.
    pub errors: Vec<String>,
}

fn strings(list: &[&str]) -> Vec<Value> {
    list.iter()
        .map(|s| Value::String((*s).to_owned()))
        .collect()
}

fn vault_verbs() -> Vec<Value> {
    defaults::VAULT_VERBS
        .iter()
        .map(|row| {
            Value::Array(vec![
                Value::String(row.binary.to_owned()),
                Value::String(row.verb.to_owned()),
                Value::String(row.instead.to_owned()),
                row.flags
                    .map_or(Value::Null, |flags| Value::String(flags.to_owned())),
            ])
        })
        .collect()
}

fn vendor_runners() -> Vec<Value> {
    defaults::VENDOR_RUNNERS
        .iter()
        .map(|row| {
            Value::Array(vec![
                Value::String(row.binary.to_owned()),
                Value::String(row.verb.to_owned()),
            ])
        })
        .collect()
}

impl Default for Config {
    fn default() -> Self {
        Config {
            protected: strings(defaults::PROTECTED),
            allowed: strings(defaults::ALLOWED),
            non_readers: strings(defaults::NON_READERS),
            interpreters: strings(defaults::INTERPRETERS),
            pattern_tools: strings(defaults::PATTERN_TOOLS),
            pattern_subcommands: strings(defaults::PATTERN_SUBCOMMANDS),
            vault_verbs: vault_verbs(),
            vendor_runners: vendor_runners(),
            secret_segments: strings(defaults::SECRET_SEGMENTS),
            secret_pairs: defaults::SECRET_SEGMENT_PAIRS,
            enabled: true,
            observe: false,
            errors: Vec::new(),
        }
    }
}

fn kept(list: &[Value]) -> impl Iterator<Item = Value> + '_ {
    list.iter()
        .filter(|entry| matches!(entry, Value::String(_) | Value::Array(_)))
        .cloned()
}

/// `key` replaces the list; `key_add` extends it.
fn merge(base: Vec<Value>, patch: &Map<String, Value>, key: &str) -> Vec<Value> {
    let mut out = match patch.get(key) {
        Some(Value::Array(list)) => kept(list).collect(),
        _ => base,
    };
    if let Some(Value::Array(add)) = patch.get(&format!("{key}_add")) {
        out.extend(kept(add));
    }
    out
}

/// One override file as an object. Absent is empty and silent; unreadable,
/// unparseable or not an object is empty, and the first two are recorded.
fn read(path: &Path, errors: &mut Vec<String>) -> Map<String, Value> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Map::new(),
        Err(error) => {
            errors.push(format!("{}: {:?}", path.display(), error.kind()));
            return Map::new();
        }
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(object)) => object,
        Ok(_) => Map::new(),
        Err(error) => {
            errors.push(format!("{}: {:?}", path.display(), error.classify()));
            Map::new()
        }
    }
}

/// The defaults, then the person's file, then the project file under `cwd`.
/// Never fails.
#[must_use]
pub fn load(cwd: &str, env: &Env) -> Config {
    let mut errors = Vec::new();
    let mut patch = read(&env.config_path(), &mut errors);
    if !cwd.is_empty() && Path::new(cwd).is_dir() {
        let mut project = read(&Path::new(cwd).join(PROJECT_FILE), &mut errors);
        project.remove("enabled");
        project.remove("observe");
        for (key, value) in project {
            patch.insert(key, value);
        }
    }

    let base = Config::default();
    let mut protected = base.protected;
    protected.extend(
        agent_stores::moved(&env.paths)
            .into_iter()
            .map(Value::String),
    );
    Config {
        protected: merge(protected, &patch, "protected"),
        allowed: merge(base.allowed, &patch, "allowed"),
        non_readers: merge(base.non_readers, &patch, "non_readers"),
        interpreters: merge(base.interpreters, &patch, "interpreters"),
        pattern_tools: merge(base.pattern_tools, &patch, "pattern_tools"),
        pattern_subcommands: merge(base.pattern_subcommands, &patch, "pattern_subcommands"),
        vault_verbs: merge(base.vault_verbs, &patch, "vault_verbs"),
        vendor_runners: merge(base.vendor_runners, &patch, "vendor_runners"),
        secret_segments: merge(base.secret_segments, &patch, "secret_segments"),
        secret_pairs: base.secret_pairs,
        // Only a literal `false` turns the engine off, and only a literal
        // `true` puts it in record-only mode: `"enabled": 0` is not a switch.
        enabled: !matches!(patch.get("enabled"), Some(Value::Bool(false))),
        observe: matches!(patch.get("observe"), Some(Value::Bool(true))),
        errors,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::string_slice, clippy::indexing_slicing)]
#[path = "config_tests.rs"]
mod tests;
