//! What setup created, so that removing it can be exact.
//!
//! # Why a receipt exists at all
//!
//! An uninstaller has to answer one question — *did I put this here?* — and
//! there are only two ways to answer it. It can compare what it finds against a
//! list of things the installer ships, or it can read a record of what that
//! installer actually wrote. The first is cheaper and it is wrong, in a way that
//! is invisible until it costs somebody their configuration:
//!
//! ```text
//! before install   permissions.allow = ["Bash(keyless ls:*)"]      <- the user's own
//! install          already present, so nothing is added
//! uninstall        the rule is in the shipped list, so it is REMOVED
//! ```
//!
//! The install was a no-op and the uninstall was destructive. That asymmetry is
//! not a corner case: it fires for anybody who had already written the rule by
//! hand, which is exactly the population most likely to run this at all.
//!
//! # The second thing it buys: a deletion that stays deleted
//!
//! An install that re-adds what a user deliberately removed is the same fault
//! pointed the other way. Without a record, "never installed" and "installed and
//! then thrown out" are the same observation — an absent rule — and an installer
//! that treats them alike overwrites a decision every time it runs.
//!
//! With a record they are distinguishable, so setup re-adds nothing it has
//! already installed once. It says what is missing and offers `--restore`. That
//! is the difference between a tool that is idempotent and a tool that is
//! merely repeatable.
//!
//! # Who writes it
//!
//! `keyless setup` alone. `files` holds the files it wrote whole; `claude`
//! holds what it merged into Claude Code's settings file, which is another
//! program's, so it records entries rather than a digest.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::audit::sha256;
use crate::mask::encodings::hex_lower;

/// The schema version. Bumped only when an older receipt would be misread.
pub const VERSION: u32 = 1;

/// One file setup wrote in full.
///
/// Files that are MERGED into rather than written whole are not recorded here;
/// see [`Receipt::claude`], which records entries instead of a file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileRecord {
    /// Where it is.
    pub path: PathBuf,
    /// Whether setup created it. A file that already existed is never deleted
    /// by an uninstall, whatever else is true of it.
    pub created: bool,
    /// The digest of the bytes setup wrote.
    ///
    /// Uninstall deletes only a file that still matches: an edited file is a
    /// file somebody took over, and taking it away would take their edit with
    /// it. Lower-case hex, so a person can compare it with `shasum -a 256`.
    pub sha256: String,
    /// Whether uninstall may remove it.
    ///
    /// `false` for anything that holds the user's own decisions — their config
    /// file above all. Removing the tool must not remove what they configured.
    pub remove_on_uninstall: bool,
}

/// What setup merged into the agent's settings file.
///
/// Entries rather than a digest,
/// because the file belongs to another program and is expected to change
/// underneath us for reasons that have nothing to do with this tool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClaudeRecord {
    /// The settings file that was merged into.
    pub settings: PathBuf,
    /// Whether that file did not exist before.
    #[serde(default)]
    pub created: bool,
    /// The events setup registered or migrated a pointer on. Uninstall removes
    /// the keyless handler on each, and setup does not re-add one somebody
    /// removed from an event on this list.
    #[serde(default)]
    pub events: Vec<String>,
    /// The `permissions.allow` rules that were added — never the ones that were
    /// already there.
    #[serde(default)]
    pub allow: Vec<String>,
    /// The `permissions.deny` rules that were added.
    #[serde(default)]
    pub deny: Vec<String>,
}

/// The record of one setup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    /// Schema version.
    pub version: u32,
    /// The `keyless` that wrote it.
    #[serde(default)]
    pub tool_version: String,
    /// When, in UTC.
    #[serde(default)]
    pub written_at: String,
    /// Files written whole.
    #[serde(default)]
    pub files: Vec<FileRecord>,
    /// The agent settings merge, when there was one.
    #[serde(default)]
    pub claude: Option<ClaudeRecord>,
    /// The directory holding the repository's `hooks/`, as `KEYLESS_PACK_DIR`
    /// names it, when setup found the Python engine there. Read before the
    /// flip, to find the engine a pointer compares against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_dir: Option<PathBuf>,
}

impl Default for Receipt {
    fn default() -> Self {
        Receipt {
            version: VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            written_at: crate::time::rfc3339_utc(crate::time::now_unix_millis()),
            files: Vec::new(),
            claude: None,
            pack_dir: None,
        }
    }
}

impl Receipt {
    /// Read the receipt at `path`, or `None` when there is none.
    ///
    /// A receipt that does not parse is reported rather than ignored. Silently
    /// treating it as absent would make an uninstall remove nothing and say
    /// nothing, which reads as "there was nothing to remove".
    ///
    /// # Errors
    ///
    /// The file exists and cannot be read or does not parse.
    pub fn load(path: &Path) -> io::Result<Option<Receipt>> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(problem) if problem.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(problem) => return Err(problem),
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|problem| io::Error::other(format!("{}: {problem}", path.display())))
    }

    /// Write it, creating the parent directory.
    ///
    /// # Errors
    ///
    /// The directory cannot be created or the file cannot be written.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        std::fs::write(path, body + "\n")
    }

    /// The record for `path`, if setup wrote it.
    #[must_use]
    pub fn file(&self, path: &Path) -> Option<&FileRecord> {
        self.files.iter().find(|record| record.path == path)
    }

    /// Record a file, replacing any earlier record of the same path.
    pub fn record_file(&mut self, record: FileRecord) {
        self.files.retain(|existing| existing.path != record.path);
        self.files.push(record);
    }
}

/// The digest of `bytes`, in the form a receipt stores.
#[must_use]
pub fn digest_of(bytes: &[u8]) -> String {
    hex_lower(&sha256::digest(bytes))
}

/// Whether the file at `path` still holds exactly what was written.
///
/// `false` for a file that is absent, unreadable, or edited. All three mean the
/// same thing to an uninstaller — *do not delete this* — which is why one
/// function answers for all three rather than three call sites deciding.
#[must_use]
pub fn unchanged(path: &Path, expected: &str) -> bool {
    std::fs::read(path).is_ok_and(|bytes| digest_of(&bytes) == expected)
}

#[cfg(test)]
#[path = "receipt_tests.rs"]
mod tests;
