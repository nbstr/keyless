//! The decision log: one row per fire, and never a value.
//!
//! The rows are the Python engine's, field for field and in the same order:
//! `ts`, `check`, `verdict`, `mode`, `tool` (at most 40 characters), `session`
//! (64), `cwd` (200), and `detail` when the check gave one. A row whose line
//! would pass `PIPE_BUF` is written without its detail and with
//! `"detail_truncated": true`, in ASCII, as Python writes it, because many
//! sessions append to this file at once and an oversized write can interleave
//! with another session's row where one under `PIPE_BUF` cannot.
//!
//! An `error` row, for a check that panicked, names the check and carries
//! nothing from the payload: its `tool`, `session` and `cwd` are empty and it has
//! no detail, because what a panic was holding is not known to be clean.
//!
//! Writing never fails a verdict. Every failure here is swallowed, because the
//! decision is already made and this is its record, not its mechanism.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use serde::Serialize;
use serde_json::{Map, Value};

use super::call::Call;

/// The largest write two appenders cannot interleave.
pub const PIPE_BUF: usize = 4096;

/// How long an append waits for the lock before writing without it.
const LOCK_DEADLINE: Duration = Duration::from_millis(500);
const LOCK_RETRY: Duration = Duration::from_millis(2);

/// Whether a row records an act or what an act would have been.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Observe,
}

impl Mode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::Observe => "observe",
        }
    }
}

/// What the engine records. A trait so the engine's tests can read rows back
/// without a file.
pub trait Sink {
    fn record(&self, row: &Row);
}

/// One decision row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub ts: String,
    pub check: String,
    pub verdict: &'static str,
    pub mode: &'static str,
    pub tool: String,
    pub session: String,
    pub cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub detail_truncated: bool,
}

fn prefix(text: &str, chars: usize) -> String {
    text.chars().take(chars).collect()
}

impl Row {
    /// A row about `call`. An empty detail is no detail, as in Python.
    #[must_use]
    pub fn about(
        check: &str,
        verdict: &'static str,
        mode: Mode,
        call: &Call,
        detail: Option<Map<String, Value>>,
    ) -> Self {
        Row {
            ts: crate::time::rfc3339_utc_seconds(crate::time::now_unix_millis()),
            check: check.to_owned(),
            verdict,
            mode: mode.as_str(),
            tool: prefix(&call.tool, 40),
            session: prefix(&call.session_id, 64),
            cwd: prefix(&call.cwd, 200),
            detail: detail.filter(|d| !d.is_empty()),
            detail_truncated: false,
        }
    }

    /// The row for a check that panicked: its id, and nothing from the call.
    #[must_use]
    pub fn error(check: &str, mode: Mode) -> Self {
        Row {
            ts: crate::time::rfc3339_utc_seconds(crate::time::now_unix_millis()),
            check: check.to_owned(),
            verdict: "error",
            mode: mode.as_str(),
            tool: String::new(),
            session: String::new(),
            cwd: String::new(),
            detail: None,
            detail_truncated: false,
        }
    }

    /// The bytes appended for this row, newline included.
    #[must_use]
    pub fn line(&self) -> Vec<u8> {
        let Ok(mut line) = serde_json::to_string(self) else {
            return Vec::new();
        };
        line.push('\n');
        if line.len() <= PIPE_BUF {
            return line.into_bytes();
        }
        let trimmed = Row {
            detail: None,
            detail_truncated: true,
            ..self.clone()
        };
        match serde_json::to_string(&trimmed) {
            Ok(line) => {
                let mut ascii = ascii_escaped(&line);
                ascii.push('\n');
                ascii.into_bytes()
            }
            Err(_) => Vec::new(),
        }
    }
}

/// `json.dumps`' default `ensure_ascii=True`: every non-ASCII character as a
/// lowercase `\uXXXX`, a surrogate pair above the basic plane. Applied to
/// serialized JSON, where a non-ASCII character can only sit inside a string.
#[must_use]
pub fn ascii_escaped(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// The decision log file.
#[derive(Debug, Clone)]
pub struct LogFile {
    path: PathBuf,
}

impl LogFile {
    #[must_use]
    pub fn at(path: PathBuf) -> Self {
        LogFile { path }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Sink for LogFile {
    fn record(&self, row: &Row) {
        let blob = row.line();
        if blob.is_empty() {
            return;
        }
        if let Some(dir) = self.path.parent()
            && !dir.as_os_str().is_empty()
        {
            let _ = DirBuilder::new().recursive(true).mode(0o700).create(dir);
        }
        let Ok(file) = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
        else {
            return;
        };
        append_locked(file, &blob);
    }
}

/// Append under an exclusive lock, waiting at most [`LOCK_DEADLINE`] for it and
/// then writing without it: an unbounded wait would stall the tool call this row
/// is about.
fn append_locked(file: File, blob: &[u8]) {
    let deadline = Instant::now() + LOCK_DEADLINE;
    let mut file = file;
    loop {
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(mut locked) => {
                let _ = locked.write_all(blob);
                return;
            }
            Err((back, Errno::EWOULDBLOCK)) if Instant::now() <= deadline => {
                file = back;
                std::thread::sleep(LOCK_RETRY);
            }
            Err((mut back, _)) => {
                let _ = back.write_all(blob);
                return;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::string_slice, clippy::indexing_slicing)]
#[path = "decisions_tests.rs"]
mod tests;
