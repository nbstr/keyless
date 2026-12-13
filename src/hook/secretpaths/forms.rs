//! Every path a candidate string could denote, and the one it resolves to.

use crate::hook::pyos::{self, Host, Raised};

/// How a candidate string reached the path that matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// As written.
    Literal,
    /// After a leading `~` or `$HOME` was expanded.
    Home,
    /// Joined onto the working directory.
    Cwd,
    /// The real path behind an existing path.
    Symlink,
    /// A path a glob expanded to.
    Glob,
    /// The real path behind a glob's hit.
    GlobSymlink,
}

impl Origin {
    /// Python's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Origin::Literal => "literal",
            Origin::Home => "home",
            Origin::Cwd => "cwd",
            Origin::Symlink => "symlink",
            Origin::Glob => "glob",
            Origin::GlobSymlink => "glob-symlink",
        }
    }

    /// The two origins where the candidate did not NAME the matched path.
    #[must_use]
    pub const fn expanded(self) -> bool {
        matches!(self, Origin::Glob | Origin::GlobSymlink)
    }
}

/// One path a candidate could denote. `via` is the base directory for `Cwd`,
/// the glob for `Glob` and `GlobSymlink`, and the path resolved for `Symlink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub path: String,
    pub origin: Origin,
    pub via: Option<String>,
}

/// `glob` stops listing after this many hits.
const MAX_GLOB: usize = 64;

/// A shell-typed path does not contain `==`; a jq filter does.
const NOT_A_PATH: &str = "==";

/// `candidate.strip().strip("'\"")`.
fn cleaned(candidate: &str) -> &str {
    pyos::strip_chars(pyos::strip(candidate), "'\"")
}

/// `^\$\{?HOME\}?/`.
fn home_var_prefix(cand: &str) -> bool {
    let Some(rest) = cand.strip_prefix('$') else {
        return false;
    };
    let rest = rest.strip_prefix('{').unwrap_or(rest);
    let Some(rest) = rest.strip_prefix("HOME") else {
        return false;
    };
    rest.strip_prefix('}').unwrap_or(rest).starts_with('/')
}

fn has_glob_chars(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

struct Forms {
    out: Vec<Form>,
}

impl Forms {
    fn add(&mut self, path: String, origin: Origin, via: Option<String>) {
        if !self.out.iter().any(|f| f.path == path) {
            self.out.push(Form { path, origin, via });
        }
    }
}

/// Every filesystem path a candidate string could denote, each with how it got
/// there, in Python's order: as written, against the working directory, the
/// real path behind it, and what a glob in it expands to.
///
/// # Errors
///
/// Where Python's raises: a `~name` holding NUL, or a working directory that
/// is gone when one is needed.
pub fn expansions_spanned(
    candidate: &str,
    cwd: &str,
    expand_globs: bool,
    host: &Host,
) -> Result<Vec<Form>, Raised> {
    if candidate.is_empty() {
        return Ok(Vec::new());
    }
    let mut cand = cleaned(candidate).to_owned();
    if cand.is_empty() || matches!(cand.as_str(), "." | ".." | "/") {
        return Ok(Vec::new());
    }
    if cand.contains(NOT_A_PATH) || cand.ends_with('/') {
        return Ok(Vec::new());
    }
    let mut written = Origin::Literal;
    if cand.starts_with('~') {
        cand = pyos::expanduser(&cand, host)?;
        written = Origin::Home;
    } else if home_var_prefix(&cand) {
        let tail = cand.split_once('/').map_or("", |(_, tail)| tail).to_owned();
        cand = pyos::join(&pyos::expanduser("~", host)?, &[&tail]);
        written = Origin::Home;
    }
    if cand.contains('$') {
        return Ok(vec![Form {
            path: cand,
            origin: written,
            via: None,
        }]);
    }

    let mut forms = Forms { out: Vec::new() };
    forms.add(cand.clone(), written, None);
    let base = if !cwd.is_empty() && pyos::isabs(cwd) {
        cwd.to_owned()
    } else {
        host.getcwd()?.to_owned()
    };
    let absolute = if pyos::isabs(&cand) {
        cand.clone()
    } else {
        pyos::normpath(&pyos::join(&base, &[&cand]))
    };
    if pyos::isabs(&cand) {
        forms.add(absolute.clone(), written, None);
    } else {
        forms.add(absolute.clone(), Origin::Cwd, Some(base));
    }
    if pyos::lexists(&absolute) {
        forms.add(
            pyos::realpath(&absolute, host),
            Origin::Symlink,
            Some(absolute),
        );
    } else if has_glob_chars(&cand) && expand_globs {
        for hit in pyos::glob(&absolute).into_iter().take(MAX_GLOB) {
            let real = pyos::realpath(&hit, host);
            forms.add(hit, Origin::Glob, Some(absolute.clone()));
            forms.add(real, Origin::GlobSymlink, Some(absolute.clone()));
        }
    }
    Ok(forms.out)
}

/// The paths of [`expansions_spanned`], in the same order.
///
/// # Errors
///
/// Where [`expansions_spanned`] raises.
pub fn expansions(
    candidate: &str,
    cwd: &str,
    expand_globs: bool,
    host: &Host,
) -> Result<Vec<String>, Raised> {
    Ok(expansions_spanned(candidate, cwd, expand_globs, host)?
        .into_iter()
        .map(|form| form.path)
        .collect())
}

/// The ONE filesystem path a candidate denotes, or `None` when it cannot be
/// resolved with confidence — which means "do not ask the filesystem", never
/// "the file is absent".
///
/// # Errors
///
/// Where Python's raises: a working directory that is gone when one is needed.
pub fn resolve(candidate: &str, cwd: &str, host: &Host) -> Result<Option<String>, Raised> {
    if candidate.is_empty() {
        return Ok(None);
    }
    let mut cand = cleaned(candidate).to_owned();
    if cand.is_empty() || matches!(cand.as_str(), "." | ".." | "/") || cand.contains('$') {
        return Ok(None);
    }
    if cand.starts_with('~') {
        if !cand.starts_with("~/") && cand != "~" {
            return Ok(None);
        }
        let home = host.home_var.clone().unwrap_or_default();
        if home.is_empty() {
            return Ok(None);
        }
        cand = if cand == "~" {
            home
        } else {
            pyos::join(&home, &[cand.get(2..).unwrap_or("")])
        };
    }
    if pyos::isabs(&cand) {
        return Ok(Some(pyos::normpath(&cand)));
    }
    let base = if !cwd.is_empty() && pyos::isabs(cwd) {
        cwd.to_owned()
    } else {
        host.getcwd()?.to_owned()
    };
    Ok(Some(pyos::normpath(&pyos::join(&base, &[&cand]))))
}
