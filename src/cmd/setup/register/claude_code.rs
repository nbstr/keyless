//! Claude Code: three pointers in `<claude dir>/settings.json`.

use std::path::{Path, PathBuf};

use crate::cmd::receipt::{ClaudeRecord, Receipt};
use crate::paths::SetupPaths;

use super::forwarder::forwarder;
use super::merge::{Options, merge};
use super::settings_io::{load, write_atomically};
use super::unmerge::unmerge;
use super::{Found, Outcome, PlannedWrite, Registration, Row};

/// Claude Code's registration.
#[derive(Debug, Clone)]
pub struct ClaudeCode {
    /// `--restore` and `--no-guide`.
    pub options: Options,
    /// What a leading `~/` or `$HOME/` in a registered command expands to,
    /// for recognising a forwarder script.
    pub home: Option<PathBuf>,
    /// The receipt's record, for doctor's rows about what setup added.
    pub recorded: Option<ClaudeRecord>,
}

impl ClaudeCode {
    /// The registration for this run.
    #[must_use]
    pub fn new(options: Options, home: Option<PathBuf>) -> Self {
        Self {
            options,
            home,
            recorded: None,
        }
    }
}

impl Registration for ClaudeCode {
    fn agent(&self) -> &'static str {
        super::pointer::AGENT
    }

    fn detect(&self, paths: &SetupPaths) -> Option<Found> {
        paths.claude_dir.is_dir().then(|| Found {
            dir: paths.claude_dir.clone(),
            settings: paths.settings(),
        })
    }

    fn plan(&self, found: &Found) -> Vec<PlannedWrite> {
        vec![PlannedWrite {
            path: found.settings.clone(),
            why: if self.options.with_guide {
                "the guards' and the guide's pointers, MERGED into".into()
            } else {
                "the guards' pointers, MERGED into".into()
            },
        }]
    }

    fn register(&self, found: &Found, bin: &Path, receipt: &mut Receipt) -> Outcome {
        let file = found.settings.clone();
        let loaded = match load(&file) {
            Ok(loaded) => loaded,
            Err(reason) => return Outcome::Refused { file, reason },
        };
        let before = receipt.claude.clone().unwrap_or_default();
        let home = self.home.clone();
        let find = move |command: &str| forwarder(command, home.as_deref());
        let merged = match merge(&loaded.doc, bin, &before, self.options, &find) {
            Ok(merged) => merged,
            Err(reason) => {
                return Outcome::Refused {
                    file,
                    reason: format!(
                        "{reason}, so nothing was merged into {}",
                        found.settings.display()
                    ),
                };
            }
        };
        let mut record = merged.record;
        record.settings.clone_from(&file);
        // Sticky: the file did not exist when setup first wrote to it. A later
        // run finds it existing because the first one created it.
        record.created = before.created || (!loaded.existed && !merged.changes.is_empty());
        if merged.changes.is_empty() {
            receipt.claude = Some(record);
            return Outcome::Unchanged {
                file,
                notes: merged.notes,
            };
        }
        if let Err(error) = write_atomically(&file, &merged.doc) {
            return Outcome::Refused {
                file,
                reason: error.to_string(),
            };
        }
        receipt.claude = Some(record);
        Outcome::Changed {
            file,
            changes: merged.changes,
            notes: merged.notes,
        }
    }

    fn unregister(&self, found: &Found, receipt: &Receipt) -> Outcome {
        let Some(record) = &receipt.claude else {
            return Outcome::Unchanged {
                file: found.settings.clone(),
                notes: vec!["the receipt records nothing merged into a settings file".into()],
            };
        };
        // The file the receipt names, which is where setup wrote: a different
        // `--claude-dir` today does not move what was written then.
        let file = record.settings.clone();
        let loaded = match load(&file) {
            Ok(loaded) => loaded,
            Err(reason) => return Outcome::Refused { file, reason },
        };
        if !loaded.existed {
            return Outcome::Unchanged {
                file,
                notes: vec!["already gone".into()],
            };
        }
        let (doc, changes) = unmerge(&loaded.doc, record);
        if changes.is_empty() {
            return Outcome::Unchanged {
                file,
                notes: vec!["nothing setup added is still there".into()],
            };
        }
        match write_atomically(&file, &doc) {
            Ok(()) => Outcome::Changed {
                file,
                changes,
                notes: Vec::new(),
            },
            Err(error) => Outcome::Refused {
                file,
                reason: error.to_string(),
            },
        }
    }

    fn doctor(&self, found: &Found, bin: &Path) -> Vec<Row> {
        super::doctor::rows(found, bin, self.home.as_deref(), self.recorded.as_ref())
    }
}
