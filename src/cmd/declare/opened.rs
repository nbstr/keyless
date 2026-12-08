//! The config file, opened for exactly one edit.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::NAME;
use crate::config::read_config_file;

use super::document::Document;
use super::persist;
use super::{EXIT_CONFIG, EXIT_IO, Outcome};

/// The config, read and parsed under the lock, ready to be edited once.
pub(super) struct Opened {
    pub(super) target: PathBuf,
    raw: Option<String>,
    pub(super) document: Document,
    // Held for as long as this value lives, which is the whole read-edit-write.
    _lock: persist::Held,
}

impl Opened {
    /// `Ok(Err(outcome))` is a refusal already explained on `notes`.
    pub(super) fn open(config: &Path, notes: &mut dyn Write) -> io::Result<Result<Self, Outcome>> {
        let target = match persist::target(config) {
            Ok(target) => target,
            Err(error) => {
                writeln!(
                    notes,
                    "{NAME}: cannot resolve {}: {error}",
                    config.display()
                )?;
                return Ok(Err(Outcome::refused(EXIT_IO, "write-failed")));
            }
        };
        let lock = match persist::lock(&target) {
            Ok(lock) => lock,
            Err(error) => {
                writeln!(
                    notes,
                    "{NAME}: cannot lock {} for writing: {error}",
                    target.display()
                )?;
                return Ok(Err(Outcome::refused(EXIT_IO, "write-failed")));
            }
        };
        let raw = match read_config_file(&target) {
            Ok(raw) => raw,
            Err(problem) => {
                writeln!(notes, "{NAME}: {problem}")?;
                return Ok(Err(Outcome::refused(EXIT_CONFIG, "refused-config")));
            }
        };
        let document = match Document::parse(raw.as_deref()) {
            Ok(document) => document,
            Err(problem) => {
                writeln!(notes, "{NAME}: {} in {}", problem, target.display())?;
                return Ok(Err(Outcome::refused(EXIT_CONFIG, "refused-config")));
            }
        };
        if document
            .config()
            .is_ok_and(|config| config.stores.daemon.enabled)
        {
            writeln!(
                notes,
                "{NAME}: the daemon is enabled, so where a name's value lives is decided by the \
                 daemon's own config, not by {}. A declaration written here would be listed by \
                 `{NAME} items` and read by nothing, and it could not be checked: the lookup would be \
                 answered from the daemon's config. Declare it there, on the machine that holds \
                 the vault.",
                target.display()
            )?;
            return Ok(Err(Outcome::refused(EXIT_CONFIG, "refused-daemon")));
        }
        Ok(Ok(Opened {
            target,
            raw,
            document,
            _lock: lock,
        }))
    }

    pub(super) fn write(&self, document: &Document) -> io::Result<Option<PathBuf>> {
        persist::replace(
            &self.target,
            self.raw.as_deref().map(str::as_bytes),
            document.render().as_bytes(),
        )
    }
}
