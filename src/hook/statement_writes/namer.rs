//! Whether a string a program holds denotes the path under judgment, and the
//! two questions asked of a program that spells a protected file only in
//! pieces. `_literal_path`, `_related`, `_namer`, `spells_settings` and
//! `writes_a_protected_file` of `hooks/keyless_hooks/statement_writes.py`.

use std::cell::RefCell;

use crate::hook::claude_settings::SETTINGS_BASENAMES;
use crate::hook::programs::Program;
use crate::hook::pyos::{Host, Raised, basename, dirname, normpath, realpath};
use crate::hook::secretpaths::resolve;
use crate::hook::shell::text::py_strip;

/// `_literal_path`.
fn literal_path(value: &str, cwd: &str, host: &Host) -> Result<Option<String>, Raised> {
    Ok(match value {
        "." | "./" => (!cwd.is_empty()).then(|| normpath(cwd)),
        ".." | "../" => (!cwd.is_empty()).then(|| dirname(&normpath(cwd))),
        "/" => Some("/".to_owned()),
        _ => resolve(value, cwd, host)?,
    })
}

/// `_related`: one path is the other, or lies below it, either way round,
/// spelled as written or behind its symlinks.
fn related(found: &str, path: &str, host: &Host) -> bool {
    let finds = [found.to_owned(), realpath(found, host)];
    let paths = [path.to_owned(), realpath(path, host)];
    finds.iter().any(|a| {
        paths.iter().any(|b| {
            a == b
                || b.starts_with(&format!("{}/", a.trim_end_matches('/')))
                || a.starts_with(&format!("{b}/"))
        })
    })
}

/// A path-shaped string this process will not expand (`$HOME/…`, `~user/…`).
fn path_shaped(value: &str) -> bool {
    value.starts_with(['~', '$', '/']) || value.contains('/')
}

/// The first error a `names` predicate met, handed back after the program is
/// judged: a predicate cannot return one, and Python's raise ends the check.
pub(super) struct Failure(RefCell<Option<Raised>>);

impl Failure {
    pub(super) fn new() -> Self {
        Failure(RefCell::new(None))
    }

    pub(super) fn keep<T: Default>(&self, found: Result<T, Raised>) -> T {
        found.unwrap_or_else(|raised| {
            self.0.borrow_mut().get_or_insert(raised);
            T::default()
        })
    }

    pub(super) fn check(self, answer: bool) -> Result<bool, Raised> {
        self.0.into_inner().map_or(Ok(answer), Err)
    }
}

/// `_namer(cand, path, cwd, protected)` asked of one program: does it write a
/// string that denotes this path, a directory above it, or a file inside it?
pub(super) fn program_writes(
    program: &Program,
    cand: &str,
    path: Option<&str>,
    cwd: &str,
    protected: &dyn Fn(&str) -> bool,
    host: &Host,
) -> Result<bool, Raised> {
    let failure = Failure::new();
    let answer = program.writes(&|value: &str| {
        let value = py_strip(value);
        if value.is_empty() {
            return false;
        }
        let Some(found) = failure.keep(literal_path(value, cwd, host)) else {
            return path_shaped(value);
        };
        match path {
            None => value == cand || protected(&found),
            Some(path) => related(&found, path, host),
        }
    });
    failure.check(answer)
}

/// `spells_settings`: does this text spell a settings file in pieces — a
/// settings basename and the directory it lives in?
#[must_use]
pub fn spells_settings(text: &str, explicit: &[String]) -> bool {
    let flat = text.replace(['\'', '"', '\\'], "");
    if !SETTINGS_BASENAMES.iter().any(|name| flat.contains(name)) {
        return false;
    }
    if flat.contains(".claude") || flat.contains("CLAUDE_CONFIG_DIR") {
        return true;
    }
    explicit
        .iter()
        .any(|p| flat.contains(basename(&dirname(p))))
}

/// `writes_a_protected_file`: does this program write ANY file `protected`
/// accepts — a constant that resolves to one, or a target that is not a
/// constant at all?
///
/// # Errors
///
/// Where resolving a string raises.
pub fn writes_a_protected_file(
    program: &Program,
    cwd: &str,
    protected: &dyn Fn(&str) -> bool,
    host: &Host,
) -> Result<bool, Raised> {
    let failure = Failure::new();
    let answer = program.writes(&|value: &str| {
        let value = py_strip(value);
        let found = if value.is_empty() {
            None
        } else {
            failure.keep(literal_path(value, cwd, host))
        };
        match found {
            None => !value.is_empty() && path_shaped(value),
            Some(found) => protected(&found),
        }
    });
    failure.check(answer)
}
