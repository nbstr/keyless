//! The check families, each a port of one module of `hooks/keyless_hooks/checks`
//! answer for answer and message for message, held to it by
//! `tests/hook_parity.rs`.
//!
//! A check here reads the [`Call`](super::call::Call) and the
//! [`Config`](super::config::Config), and the files its verdict is about; what a
//! Python check read from `os.environ` it reads from the process environment
//! here, through the same names. The reasoning behind each rule is written once,
//! in the Python module, and stays there until that module is deleted.

pub mod clobber;
pub mod dest_write;
pub mod env_dump;
pub mod file_read;
pub mod run_config;
pub mod switch;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod test_support;
pub mod vault;
pub mod writes;

use std::path::PathBuf;

use serde_json::{Map, Value};

use super::pyos::{self, Host, Raised};
use super::secretpaths::names_in;
use super::served::{self, Served};

/// The string entries of a config list. Python's `x in cfg.<list>` never
/// matches a list entry against a string, so dropping them is the same answer.
#[must_use]
pub fn strings(list: &[Value]) -> Vec<&str> {
    list.iter().filter_map(Value::as_str).collect()
}

/// `text[:n]`, counted in characters as Python counts a `str`.
#[must_use]
pub fn prefix(text: &str, chars: usize) -> String {
    text.chars().take(chars).collect()
}

/// `os.path.isfile(p)`: false for anything that is not a regular file once
/// symlinks are followed, and for a path the OS cannot even be asked about.
#[must_use]
pub fn isfile(p: &str) -> bool {
    pyos::to_path(p).is_some_and(|path| path.is_file())
}

/// `os.environ.get(name)` when it is set and not empty.
fn env_set(name: &str) -> Option<String> {
    std::env::var_os(name)
        .map(|v| pyos::lossy(&v))
        .filter(|v| !v.is_empty())
}

/// `served.served()`: what keyless will serve, read from the config `keyless
/// ls` reads, by the one rule in `src/paths/resolve.rs`.
///
/// # Errors
///
/// Where Python's raises: see [`served::served`].
pub fn served_now(host: &Host) -> Result<Served, Raised> {
    let config: PathBuf = crate::paths::resolve::Resolution::discover(None)
        .config
        .path;
    served::served(&config, env_set("KEYLESS_SOCKET").as_deref(), host)
}

/// `served.advice_lines(names, served())`, each line behind `indent`, joined
/// by newlines.
///
/// # Errors
///
/// Where Python's raises: see [`served_now`].
pub fn remedy(names: &[String], indent: &str, host: &Host) -> Result<String, Raised> {
    let result = served_now(host)?;
    Ok(served::advice_lines(names, &result)
        .iter()
        .map(|line| format!("{indent}{line}"))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The names a file declares, as the two checks' `_names_for` reads them:
/// `names_in` on a regular file, else nothing, `unreadable`.
#[must_use]
pub fn names_for(target: &str) -> (Vec<String>, &'static str) {
    if isfile(target) {
        names_in(target)
    } else {
        (Vec::new(), "unreadable")
    }
}

/// `"(none readable: %s)" % (note or "unknown")`'s inner half.
#[must_use]
pub fn note_or_unknown(note: &str) -> &str {
    if note.is_empty() { "unknown" } else { note }
}

/// `names[:25]` joined, and the `" …and N more"` tail when there are more.
#[must_use]
pub fn listed(names: &[String]) -> (String, String) {
    let shown = names.get(..names.len().min(25)).unwrap_or_default();
    let more = if names.len() > 25 {
        format!(" …and {} more", names.len() - 25)
    } else {
        String::new()
    };
    (shown.join(", "), more)
}

/// A decision row's detail, from `(key, value)` pairs in Python's order.
#[must_use]
pub fn detail(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}
