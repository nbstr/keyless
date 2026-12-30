//! Opening a script the shell will run: which files are read, within which
//! bounds, and what one call has read so far.

use std::collections::HashSet;

use super::SHELLS;
use super::comments::blank_comments;
use crate::hook::scriptpaths::{
    MAX_SCRIPT_BYTES, MAX_TOTAL_BYTES, executable, read, regular, size,
};
use crate::hook::shell::text::py_space;

// debt: the vault scan follows scripts three levels deep, so a runner four
//       scripts down is not read. How MANY one call reads is bounded by their
//       bytes alone, `MAX_TOTAL_BYTES`.
//       Upgrade trigger: an adversarial case or a replayed session reaches a
//       runner at depth four.

/// Bytes read from a path-run file to decide whether it is a shell script.
const SNIFF: usize = 4096;

/// What one Bash call's script files hold, and what could not be read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The whole text of the call, which a script's program names are judged
    /// against as well as the script's own.
    pub call: String,
    /// Paths already refused, so each is reported once.
    pub refused: HashSet<String>,
    /// Paths already read: a file sourced four times is one text.
    pub seen: HashSet<String>,
    /// `(path, "written")`: the call writes the file and runs it.
    pub unread: Vec<(String, &'static str)>,
    pub bytes: usize,
    /// The scan stopped before it had read every text.
    pub overrun: bool,
}

impl Reading {
    /// Records a file the call runs and this cannot read as it will run, once.
    pub fn refuse(&mut self, path: &str, reason: &'static str) {
        if self.refused.insert(path.to_owned()) {
            self.unread.push((path.to_owned(), reason));
        }
    }
}

/// `_runs_as_shell`: does a file run DIRECTLY by path execute as a shell
/// script? By its `#!` line when it has one; with none, a text file is run by
/// the shell as `sh` (ENOEXEC), and a binary, a NUL in its first bytes, is not.
pub(super) fn runs_as_shell(head: &[u8]) -> bool {
    let Some(rest) = head.strip_prefix(b"#!") else {
        return !head.contains(&0);
    };
    let line = rest.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let words: Vec<&str> = line.split(py_space).filter(|w| !w.is_empty()).collect();
    let Some(first) = words.first() else {
        return false;
    };
    let mut prog = basename(first);
    if prog == "env" {
        prog = words
            .iter()
            .skip(1)
            .find(|w| !w.starts_with('-') && !w.contains('='))
            .map_or("", |w| basename(w));
    }
    SHELLS.contains(&prog)
}

/// `w.rsplit("/", 1)[-1]`.
fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// `_admit`: the script's text with comments blanked, or `None`.
///
/// `None` for a file already read in this call, one the shell would not run,
/// and one over the size bound. A file run BY PATH must carry the execute bit,
/// which is also what keeps a quoted data path in a heredoc body from reading
/// as a script.
pub(super) fn admit(path: &str, reading: &mut Reading, by_path: bool) -> Option<String> {
    if reading.seen.contains(path) || !regular(path) {
        return None;
    }
    let nbytes = usize::try_from(size(path)).ok()?;
    if by_path {
        if !executable(path) {
            return None;
        }
        let sniff = read(path, SNIFF)?;
        if !runs_as_shell(&sniff) {
            return None;
        }
    }
    if nbytes > MAX_SCRIPT_BYTES || reading.bytes + nbytes > MAX_TOTAL_BYTES {
        return None;
    }
    reading.seen.insert(path.to_owned());
    let raw = read(path, MAX_SCRIPT_BYTES)?;
    reading.bytes += raw.len();
    Some(blank_comments(&String::from_utf8_lossy(&raw)))
}
