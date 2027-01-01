//! The shadow log and its counters, in the hook state directory beside
//! `hook-decisions.jsonl`.
//!
//! - `hook-shadow.jsonl`: one row per disagreement. Before an append would take
//!   it past [`CAP_BYTES`], it is renamed to `hook-shadow.jsonl.1`, replacing
//!   the previous one, so the two files together never hold much more than
//!   twice the cap.
//! - `hook-shadow-counts.json`: every shadow call and every disagreement, per
//!   event, since the first shadow call. Rotation never touches it, so "no
//!   disagreement over 20,000 `PreToolUse` calls" stays measurable after the
//!   rows that would show one have rotated away.
//!
//! Many sessions write at once, so both are changed under one lock,
//! `hook-shadow.lock`, waited on for at most [`LOCK_DEADLINE`]. Past that, the
//! row is appended without the lock and the counters are not updated.
//!
//! ```text
//! # debt: a call whose lock wait passes 500 ms goes uncounted.
//! #       Upgrade trigger: a soak whose counted calls fall short of the
//! #       decision log's PreToolUse rows for the same window.
//! ```
//!
//! Writing never fails the call: the answer is already given, and this is its
//! record.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};

/// The disagreement rows.
pub const LOG: &str = "hook-shadow.jsonl";
/// The rows rotated out of [`LOG`].
pub const ROTATED: &str = "hook-shadow.jsonl.1";
/// The counters.
pub const COUNTS: &str = "hook-shadow-counts.json";
/// The lock both are changed under.
pub const LOCK: &str = "hook-shadow.lock";

/// The size [`LOG`] is rotated at.
pub const CAP_BYTES: u64 = 4 * 1024 * 1024;

/// How long a writer waits for the lock.
const LOCK_DEADLINE: Duration = Duration::from_millis(500);
const LOCK_RETRY: Duration = Duration::from_millis(2);

/// The variable a debug build reads to lower [`CAP_BYTES`], so a test can drive
/// a rotation with a few rows. A release build reads no such variable.
pub const TEST_CAP_ENV: &str = "KEYLESS_HOOK_TEST_SHADOW_CAP";

/// Every shadow call and disagreement since `since`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// When the first counted call was made, RFC 3339 UTC.
    #[serde(default)]
    pub since: String,
    /// When the last counted call was made.
    #[serde(default)]
    pub last: String,
    /// Shadow calls, by event name.
    #[serde(default)]
    pub calls: BTreeMap<String, u64>,
    /// Calls on which the two engines disagreed, by event name.
    #[serde(default)]
    pub disagreements: BTreeMap<String, u64>,
}

impl Counts {
    /// Shadow calls on `event`.
    #[must_use]
    pub fn calls_on(&self, event: &str) -> u64 {
        self.calls.get(event).copied().unwrap_or(0)
    }

    /// Disagreements on `event`.
    #[must_use]
    pub fn disagreements_on(&self, event: &str) -> u64 {
        self.disagreements.get(event).copied().unwrap_or(0)
    }
}

/// The shadow files in one state directory.
#[derive(Debug, Clone)]
pub struct ShadowLog {
    dir: PathBuf,
    cap: u64,
}

fn cap_for_process() -> u64 {
    #[cfg(debug_assertions)]
    {
        std::env::var(TEST_CAP_ENV)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(CAP_BYTES)
    }
    #[cfg(not(debug_assertions))]
    {
        CAP_BYTES
    }
}

impl ShadowLog {
    /// The files in `dir`, rotated at `cap` bytes.
    #[must_use]
    pub fn new(dir: PathBuf, cap: u64) -> Self {
        ShadowLog { dir, cap }
    }

    /// The files in `dir`, rotated at [`CAP_BYTES`].
    #[must_use]
    pub fn for_process(dir: PathBuf) -> Self {
        Self::new(dir, cap_for_process())
    }

    #[must_use]
    pub fn log_path(&self) -> PathBuf {
        self.dir.join(LOG)
    }

    #[must_use]
    pub fn rotated_path(&self) -> PathBuf {
        self.dir.join(ROTATED)
    }

    #[must_use]
    pub fn counts_path(&self) -> PathBuf {
        self.dir.join(COUNTS)
    }

    /// The counters, or `None` when there are none or they do not parse.
    #[must_use]
    pub fn counts(&self) -> Option<Counts> {
        let bytes = std::fs::read(self.counts_path()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Count one shadow call on `event`, and append `row` when the engines
    /// disagreed. `row` is one JSON line, newline included.
    pub fn record(&self, event: &str, row: Option<&[u8]>) {
        let _ = DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir);
        let lock = self.lock();
        if let Some(row) = row {
            if lock.is_some() {
                self.rotate_for(row.len() as u64);
            }
            append(&self.log_path(), row);
        }
        if lock.is_some() {
            self.count(event, row.is_some());
        }
    }

    fn lock(&self) -> Option<Flock<File>> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.dir.join(LOCK))
            .ok()?;
        let deadline = Instant::now() + LOCK_DEADLINE;
        loop {
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(locked) => return Some(locked),
                Err((back, Errno::EWOULDBLOCK)) if Instant::now() <= deadline => {
                    file = back;
                    std::thread::sleep(LOCK_RETRY);
                }
                Err(_) => return None,
            }
        }
    }

    /// Rename the log aside when `incoming` more bytes would pass the cap.
    fn rotate_for(&self, incoming: u64) {
        let size = std::fs::metadata(self.log_path()).map_or(0, |m| m.len());
        if size > 0 && size.saturating_add(incoming) > self.cap {
            let _ = std::fs::rename(self.log_path(), self.rotated_path());
        }
    }

    fn count(&self, event: &str, disagreed: bool) {
        let now = crate::time::rfc3339_utc_seconds(crate::time::now_unix_millis());
        let mut counts = self.counts().unwrap_or_default();
        if counts.since.is_empty() {
            counts.since.clone_from(&now);
        }
        counts.last = now;
        *counts.calls.entry(event.to_owned()).or_insert(0) += 1;
        if disagreed {
            *counts.disagreements.entry(event.to_owned()).or_insert(0) += 1;
        }
        let Ok(mut body) = serde_json::to_vec_pretty(&counts) else {
            return;
        };
        body.push(b'\n');
        // A rename, so a reader never sees half a file and a crash mid-write
        // leaves the previous counts standing.
        let staged = self.dir.join(format!("{COUNTS}.tmp"));
        let written = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&staged)
            .and_then(|mut file| file.write_all(&body));
        if written.is_ok() {
            let _ = std::fs::rename(&staged, self.counts_path());
        }
    }
}

fn append(path: &Path, row: &[u8]) {
    if let Ok(mut file) = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
    {
        let _ = file.write_all(row);
    }
}
