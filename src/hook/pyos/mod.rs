//! Python's `posixpath`, `str.strip` and the filesystem questions the path
//! modules ask, written to answer exactly what Python 3 answers.
//!
//! The ported modules (`secretpaths`, `scriptpaths`, `targets`) decide on the
//! STRING a path is spelled as, so "the same behaviour" means the same string
//! out of every one of these, not merely the same file. Each function names the
//! CPython function it reproduces; `tests/hook_paths.rs` holds every one to
//! Python on recorded and generated inputs.
//!
//! Paths are `str` in the Python engine and `&str` here.
//!
//! debt: a file name that is not UTF-8, read off the disk by a glob or a
//!       `readlink`, is converted lossily here, where Python keeps its bytes as
//!       surrogate escapes, so the two spell that path differently. Only Linux
//!       can hold such a name (APFS refuses one), and every protected pattern is
//!       ASCII, so a match on the rest of the name is unchanged.
//!       Upgrade trigger: a protected or allowed pattern that is not ASCII, or a
//!       parity case on Linux whose glob lists a non-UTF-8 name.

use std::os::unix::ffi::OsStrExt;

mod fnmatch;
mod fs;
mod glob;
mod path;

pub use fnmatch::{filter, fnmatch};
pub use fs::{isdir, lexists, listdir, realpath, to_path};
pub use glob::glob;
pub use path::{basename, dirname, expanduser, isabs, join, normpath, split, splitext};

impl Host {
    /// `os.getcwd()`.
    ///
    /// # Errors
    ///
    /// Where Python's raises.
    pub fn getcwd(&self) -> Result<&str, Raised> {
        self.cwd
            .as_deref()
            .ok_or(Raised("FileNotFoundError: os.getcwd()"))
    }
}

/// Python raised where the ported function was called: the check that called
/// it fails as a whole, as the Python engine's check did. Carries what Python
/// raised, for the error row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raised(pub &'static str);

/// What a path function needs from the process: the raw `HOME` and the
/// working directory, given rather than read so a test supplies both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// `HOME` exactly as set; `None` when unset.
    pub home_var: Option<String>,
    /// `os.getcwd()`; `None` where it raises, as it does once the working
    /// directory has been removed.
    pub cwd: Option<String>,
}

impl Host {
    /// This process's.
    #[must_use]
    pub fn from_process() -> Self {
        Host {
            home_var: std::env::var_os("HOME").map(|v| lossy(&v)),
            cwd: std::env::current_dir().ok().map(|d| lossy(d.as_os_str())),
        }
    }
}

/// A filesystem string as Python would hold it, as far as UTF-8 allows.
#[must_use]
pub fn lossy(raw: &std::ffi::OsStr) -> String {
    String::from_utf8_lossy(raw.as_bytes()).into_owned()
}

/// `str.isspace()` for one character: Unicode `White_Space`, plus the four
/// ASCII separators `\x1c`..`\x1f` Python counts and Rust does not.
#[must_use]
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `s.strip()`.
#[must_use]
pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// `s.strip(chars)`.
#[must_use]
pub fn strip_chars<'a>(s: &'a str, chars: &str) -> &'a str {
    s.trim_matches(|c| chars.contains(c))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "../pyos_tests.rs"]
mod tests;
