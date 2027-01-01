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
mod glob;
mod keys;
mod names;
mod sentence;

pub use forms::{Form, Origin, expansions, expansions_spanned, resolve};
pub use names::names_in;
pub use sentence::match_sentence;

use glob::path_matches;

use std::collections::HashMap;

use serde_json::Value;

use super::pyos::{Host, Raised};

/// `ALLOW_LIST_REMEDY`: the config the allow-list refusals prescribe, written
/// once so the key name cannot drift from the loader that reads it. The loader
/// reads the bare `allowed` as a REPLACEMENT and `allowed_add` as an extension
/// ([`crate::hook::config`]), so naming the bare key would prescribe a file that
/// drops every default exemption. The vault gates never print it: no row in
/// `vault_verbs` or `vendor_runners` reads `allowed`.
pub const ALLOW_LIST_REMEDY: &str = "`allowed_add` in ~/.config/keyless/hooks.json, or in \
`.keyless-hooks.json` in the project (the bare `allowed` key REPLACES the defaults rather than \
extending them)";

/// What [`is_protected`] answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    pub pattern: String,
    pub path: String,
    pub origin: Origin,
    pub via: Option<String>,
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

/// [`is_protected`] for one call: both lists and the host are the call's, and
/// each candidate is judged once from each directory it is asked about.
///
/// A command is read in several views (as written, with its assignments
/// expanded, with its substitutions flattened, …) and most views repeat most
/// statements, so the same candidate reaches [`is_protected`] several times in
/// one call, from the same directories, and each time pays its filesystem
/// reads and its pattern matches again (#185). Within one call the answer is
/// the same every time, unless a file changes in the call's own milliseconds,
/// a race any two reads already have. The directory is part of the question,
/// because a statement may run in several. A `Judge` lives as long as the
/// check's reading of one call and is dropped with it, so nothing is kept
/// across calls, or across two calls made in one process. An answer that
/// raises is not kept.
pub struct Judge<'a> {
    protected: &'a [Value],
    allowed: &'a [Value],
    host: &'a Host,
    seen: HashMap<(String, String, bool), Option<Protection>>,
}

impl<'a> Judge<'a> {
    #[must_use]
    pub fn new(protected: &'a [Value], allowed: &'a [Value], host: &'a Host) -> Self {
        Judge {
            protected,
            allowed,
            host,
            seen: HashMap::new(),
        }
    }

    /// [`is_protected`] from `cwd`, with this call's lists and host.
    ///
    /// # Errors
    ///
    /// Where [`is_protected`] raises.
    pub fn is_protected(
        &mut self,
        candidate: &str,
        cwd: &str,
        expand_globs: bool,
    ) -> Result<Option<Protection>, Raised> {
        let key = (candidate.to_owned(), cwd.to_owned(), expand_globs);
        if let Some(found) = self.seen.get(&key) {
            return Ok(found.clone());
        }
        let found = is_protected(
            candidate,
            cwd,
            self.protected,
            self.allowed,
            expand_globs,
            self.host,
        )?;
        self.seen.insert(key, found.clone());
        Ok(found)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "../secretpaths_tests.rs"]
mod tests;
