//! Does this string name a file whose content is a credential — and what NAMES
//! does that file declare?
//!
//! The port of `hooks/keyless_hooks/secretpaths.py`, function for function and
//! answer for answer; `tests/hook_paths.rs` holds the two to the same output on
//! every call the parity corpora make and on generated inputs. The reasoning
//! behind each rule is written once, in the Python module, and stays there
//! until that module is deleted; what is here is what a reader of this file
//! needs to read this file.
//!
//! **No rule here may depend on whether a file exists**, except that a path
//! which exists is also followed through its symlinks and a glob is expanded
//! against the disk: every decision is about the STRING. **A name may leave
//! [`names_in`]; a value may not.**

mod forms;
mod keys;
mod names;
mod sentence;

pub use forms::{Form, Origin, expansions, expansions_spanned, resolve};
pub use names::names_in;
pub use sentence::match_sentence;

use serde_json::Value;

use super::pyos::{self, Host, Raised};

/// What [`is_protected`] answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    pub pattern: String,
    pub path: String,
    pub origin: Origin,
    pub via: Option<String>,
}

/// One glob against one path: anchored when it holds a `/`, else against the
/// basename at any depth.
fn path_matches(path: &str, pattern: &Value, host: &Host) -> Result<bool, Raised> {
    let pattern = match pattern {
        Value::String(text) if text.is_empty() => return Ok(false),
        Value::String(text) => text,
        Value::Array(list) if list.is_empty() => return Ok(false),
        // A non-empty list has no `startswith`: Python raises AttributeError.
        _ => return Err(Raised("AttributeError: a list entry is not a pattern")),
    };
    let pattern = if pattern.starts_with('~') {
        pyos::expanduser(pattern, host)?
    } else {
        pattern.clone()
    };
    Ok(if pattern.contains('/') {
        pyos::fnmatch(path, &pattern)
    } else {
        pyos::fnmatch(pyos::basename(path), &pattern)
    })
}

fn pattern_text(pattern: &Value) -> String {
    match pattern {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The `allowed` pattern that exempts this candidate, or `None`.
///
/// # Errors
///
/// Where Python's raises: see [`expansions_spanned`], and a non-empty list in
/// `allowed`.
pub fn is_allowed(
    candidate: &str,
    cwd: &str,
    allowed: &[Value],
    expand_globs: bool,
    host: &Host,
) -> Result<Option<String>, Raised> {
    for form in expansions(candidate, cwd, expand_globs, host)? {
        for pattern in allowed {
            if path_matches(&form, pattern, host)? {
                return Ok(Some(pattern_text(pattern)));
            }
        }
    }
    Ok(None)
}

/// The [`Protection`] covering this candidate, or `None`. The allow list is
/// asked first, so an exclusion is never shadowed by a broader glob.
///
/// # Errors
///
/// Where Python's raises: see [`is_allowed`].
pub fn is_protected(
    candidate: &str,
    cwd: &str,
    protected: &[Value],
    allowed: &[Value],
    expand_globs: bool,
    host: &Host,
) -> Result<Option<Protection>, Raised> {
    let forms = expansions_spanned(candidate, cwd, expand_globs, host)?;
    if forms.is_empty() || is_allowed(candidate, cwd, allowed, expand_globs, host)?.is_some() {
        return Ok(None);
    }
    for form in forms {
        for pattern in protected {
            if path_matches(&form.path, pattern, host)? {
                return Ok(Some(Protection {
                    pattern: pattern_text(pattern),
                    path: form.path,
                    origin: form.origin,
                    via: form.via,
                }));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "../secretpaths_tests.rs"]
mod tests;
