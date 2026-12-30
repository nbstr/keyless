//! Naming and opening a file a command will run, without ever blocking the
//! hook.
//!
//! The port of `hooks/keyless_hooks/scriptpaths.py`, shared by the script and
//! manifest checks. A path that does not exist, is not a regular file, or
//! cannot be opened yields nothing: the hook runs as the same user as the
//! shell, so a file this cannot read the shell cannot run either. A FIFO or a
//! device is never opened, because `open` on one blocks.
//!
//! debt: a path holding a variable, a substitution, a glob or an escape is not
//!       resolved, so `bash "$S"` runs a file nothing here reads. Refusing
//!       those would refuse the ordinary shape of most build tooling.
//!       Upgrade trigger: a replayed session or an adversarial row reaches a
//!       vendor runner or a print verb through a dynamic script path.

use std::io::Read;
use std::os::unix::fs::MetadataExt;

use super::pyos::{self, Host, Raised};

/// The largest script read. Past it a runner inside is not seen; the bound is
/// the scan's cost against the hook's timeout, argued in the Python module.
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// The most read across one call.
pub const MAX_TOTAL_BYTES: usize = 512 * 1024;

/// `shellview.unquote`: one pair of matching outer quotes removed.
fn unquote(token: &str) -> &str {
    let mut chars = token.chars();
    match (chars.next(), chars.next_back()) {
        (Some(first), Some(last)) if first == last && (first == '\'' || first == '"') => {
            chars.as_str()
        }
        _ => token,
    }
}

/// `[$`*?\[\\]`: what this cannot name.
fn unresolvable(path: &str) -> bool {
    path.contains(['$', '`', '*', '?', '[', '\\'])
}

/// `HOME`, else `~` as `expanduser` reads it.
///
/// # Errors
///
/// None in practice: `~` alone names no user, so `expanduser` cannot raise.
pub fn home(host: &Host) -> Result<String, Raised> {
    match &host.home_var {
        Some(home) if !home.is_empty() => Ok(home.clone()),
        _ => pyos::expanduser("~", host),
    }
}

/// An absolute path for this shell word, or `None` when it cannot be named.
///
/// # Errors
///
/// Where [`home`] does.
pub fn resolve(word: &str, cwd: &str, host: &Host) -> Result<Option<String>, Raised> {
    let mut path = unquote(word).to_owned();
    if path.is_empty() {
        return Ok(None);
    }
    for spelling in ["${HOME}", "$HOME"] {
        if let Some(rest) = path.strip_prefix(spelling) {
            path = format!("{}{rest}", home(host)?);
        }
    }
    if !cwd.is_empty() {
        // `$PWD/x.sh` is `x.sh`: the shell keeps PWD at the directory it stands in.
        let rest = ["${PWD}", "$PWD"]
            .into_iter()
            .find_map(|spelling| path.strip_prefix(spelling))
            .filter(|rest| rest.is_empty() || rest.starts_with('/'));
        if let Some(rest) = rest {
            path = format!("{cwd}{rest}");
        }
    }
    if path == "~" || path.starts_with("~/") {
        path = format!("{}{}", home(host)?, path.get(1..).unwrap_or(""));
    }
    if unresolvable(&path) {
        return Ok(None);
    }
    if !pyos::isabs(&path) {
        if cwd.is_empty() {
            return Ok(None);
        }
        path = pyos::join(cwd, &[&path]);
    }
    Ok(Some(pyos::normpath(&path)))
}

fn stat(path: &str) -> Option<std::fs::Metadata> {
    std::fs::metadata(pyos::to_path(path)?).ok()
}

/// True when `path` is a regular file — the only kind it is safe to open.
#[must_use]
pub fn regular(path: &str) -> bool {
    stat(path).is_some_and(|m| m.file_type().is_file())
}

/// True when the shell may run `path` directly: it has the execute bit for
/// this user, as `access(2)` answers.
#[must_use]
pub fn executable(path: &str) -> bool {
    pyos::to_path(path)
        .is_some_and(|p| nix::unistd::access(p.as_path(), nix::unistd::AccessFlags::X_OK).is_ok())
}

/// The file's size, or -1 when it cannot be stated.
#[must_use]
pub fn size(path: &str) -> i64 {
    stat(path).map_or(-1, |m| i64::try_from(m.size()).unwrap_or(i64::MAX))
}

/// Up to `limit` bytes of a REGULAR file, or `None`.
#[must_use]
pub fn read(path: &str, limit: usize) -> Option<Vec<u8>> {
    if !regular(path) {
        return None;
    }
    let file = std::fs::File::open(pyos::to_path(path)?).ok()?;
    let mut out = Vec::new();
    file.take(limit as u64).read_to_end(&mut out).ok()?;
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{resolve, unquote};
    use crate::hook::pyos::Host;

    #[test]
    fn a_word_resolves_as_the_python_module_resolves_it() {
        let host = Host {
            home_var: Some("/h".to_owned()),
            cwd: Some("/w".to_owned()),
        };
        assert_eq!(unquote("'a'"), "a");
        assert_eq!(unquote("'"), "'");
        assert_eq!(unquote("\"a'"), "\"a'");
        let r = |w: &str, cwd: &str| resolve(w, cwd, &host).unwrap();
        assert_eq!(r("$HOME/x.sh", ""), Some("/h/x.sh".to_owned()));
        assert_eq!(r("${HOME}/x.sh", ""), Some("/h/x.sh".to_owned()));
        assert_eq!(r("~/foo/x.sh", ""), Some("/h/foo/x.sh".to_owned()));
        assert_eq!(r("./a/../b.sh", "/p"), Some("/p/b.sh".to_owned()));
        assert_eq!(r("b.sh", ""), None);
        assert_eq!(r("$S", "/p"), None);
        assert_eq!(r("x*.sh", "/p"), None);
    }

    #[test]
    fn the_working_directory_is_read_where_the_shell_keeps_it() {
        let host = Host {
            home_var: Some("/h".to_owned()),
            cwd: Some("/w".to_owned()),
        };
        let r = |w: &str, cwd: &str| resolve(w, cwd, &host).unwrap();
        let x = Some("/p/x.sh".to_owned());
        assert_eq!(r("$PWD/x.sh", "/p"), x);
        assert_eq!(r("${PWD}/x.sh", "/p"), x);
        assert_eq!(r("\"$PWD/x.sh\"", "/p"), x);
        assert_eq!(r("$PWD/../p/x.sh", "/p"), x);
        assert_eq!(r("$PWD", "/p"), Some("/p".to_owned()));
        assert_eq!(r("${PWD}", "/p"), Some("/p".to_owned()));
        // Another variable, another place in the word, or no directory known.
        for word in ["$PWDX/x.sh", "${PWD}x.sh", "$PWD.sh", "${PWDX}/x.sh"] {
            assert_eq!(r(word, "/p"), None, "{word}");
        }
        assert_eq!(r("a/$PWD/x.sh", "/p"), None);
        assert_eq!(r("$PWD/$S", "/p"), None);
        assert_eq!(r("$PWD/x.sh", ""), None);
        // A directory whose own name spells the variable is not read twice.
        assert_eq!(r("$PWD/x.sh", "$PWD"), None);
    }
}
