//! One protected or allowed entry against one path, the way Python's
//! `fnmatch` answers it, and cheaply on the path that rules an entry out.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use serde_json::Value;

use crate::hook::pyos::{self, Host, Raised};

/// One glob against one path: anchored when it holds a `/`, else against the
/// basename at any depth.
///
/// Every candidate form of every call is asked about every entry, so the path
/// that rules an entry out is the one that has to be cheap. A glob matches from
/// its first character, so a subject that does not start with the glob's
/// literal head cannot match it: that byte comparison is asked first, with the
/// head of a `~` entry measured once beside its expansion, and `fnmatch` runs
/// only for a subject that passes it.
pub(super) fn path_matches(path: &str, pattern: &Value, host: &Host) -> Result<bool, Raised> {
    let pattern = match pattern {
        Value::String(text) if text.is_empty() => return Ok(false),
        Value::String(text) => text,
        Value::Array(list) if list.is_empty() => return Ok(false),
        // A non-empty list has no `startswith`: Python raises AttributeError.
        _ => return Err(Raised("AttributeError: a list entry is not a pattern")),
    };
    let expanded;
    let (pattern, head): (&str, usize) = if pattern.starts_with('~') {
        expanded = homed(pattern, host)?;
        (&expanded.text, expanded.head)
    } else {
        (pattern.as_str(), head_len(pattern))
    };
    let subject = if pattern.contains('/') {
        path
    } else {
        pyos::basename(path)
    };
    Ok(subject
        .as_bytes()
        .starts_with(pattern.as_bytes().get(..head).unwrap_or(b""))
        && pyos::fnmatch(subject, pattern))
}

/// A `~` pattern expanded, with the length of its literal head.
#[derive(Clone)]
struct Expanded {
    text: Rc<str>,
    head: usize,
}

/// The `~` patterns expanded under one `HOME`, by pattern.
type Homed = (Option<String>, HashMap<String, Expanded>);

thread_local! {
    /// One table per `HOME` a check has asked under, so a process handed two
    /// `HOME`s keeps each one's answers.
    static HOMED: RefCell<Vec<Homed>> = const { RefCell::new(Vec::new()) };
}

/// The byte length of a glob's literal head: everything before its first
/// `*`, `?` or `[`.
fn head_len(pattern: &str) -> usize {
    pattern
        .bytes()
        .position(|b| matches!(b, b'*' | b'?' | b'['))
        .unwrap_or(pattern.len())
}

/// `os.path.expanduser(pattern)`, worked out once per pattern and `HOME`.
///
/// A protected pattern is expanded for every form of every candidate it is
/// matched against (#185), so a hit is looked up by the pattern and the `HOME`
/// as borrowed and hands back a shared string: it allocates nothing. The
/// answer depends on the pattern, on `HOME`, and for `~user` on the password
/// database, which does not change under a running process. An expansion that
/// raises is not kept: it raises again, as Python's does.
fn homed(pattern: &str, host: &Host) -> Result<Expanded, Raised> {
    let home = host.home_var.as_deref();
    let kept = HOMED.with(|cell| {
        cell.borrow()
            .iter()
            .find(|(under, _)| under.as_deref() == home)
            .and_then(|(_, table)| table.get(pattern).cloned())
    });
    if let Some(done) = kept {
        return Ok(done);
    }
    let text: Rc<str> = Rc::from(pyos::expanduser(pattern, host)?);
    let done = Expanded {
        head: head_len(&text),
        text,
    };
    HOMED.with(|cell| {
        let mut homes = cell.borrow_mut();
        // Bounded like the compiled patterns: a config holds a few dozen,
        // and only a process handed patterns or homes without end reaches this.
        if homes.iter().map(|(_, t)| t.len()).sum::<usize>() >= HOMED_KEPT {
            homes.clear();
        }
        let at = match homes.iter().position(|(under, _)| under.as_deref() == home) {
            Some(at) => at,
            None => {
                homes.push((host.home_var.clone(), HashMap::new()));
                homes.len() - 1
            }
        };
        if let Some((_, table)) = homes.get_mut(at) {
            table.insert(pattern.to_owned(), done.clone());
        }
    });
    Ok(done)
}

/// How many expansions [`homed`] keeps before it starts again.
pub(super) const HOMED_KEPT: usize = 1024;

/// How many expansions are kept right now, over every `HOME`.
#[cfg(test)]
pub(super) fn kept_expansions() -> usize {
    HOMED.with(|cell| cell.borrow().iter().map(|(_, t)| t.len()).sum())
}
