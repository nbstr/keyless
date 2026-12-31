//! Registering `keyless` with an agent harness: the setup half of the agent
//! seam, beside the wire half in [`crate::hook::adapter`].
//!
//! The trait is ADR 0009's `Registration`, so an agent added later is one more
//! implementation and setup, uninstall and doctor do not change. It lives
//! under `cmd`, not `hook`, so `keyless hook` never links code it does not
//! run. Claude Code is the one implementation (ADR 0006): its settings file
//! gets three pointers that name the binary and a verb and nothing else.
//!
//! What varies per run (`--restore`, `--no-guide`) is the implementation's own
//! state rather than an argument, which keeps the trait's methods ADR 0009's.

use std::path::{Path, PathBuf};

use crate::cmd::receipt::Receipt;
use crate::cmd::status::Mark;
use crate::paths::SetupPaths;

mod claude_code;
mod doctor;
mod probe;
pub(crate) mod forwarder;
pub(crate) mod json;
pub(crate) mod merge;
pub(crate) mod pointer;
pub(crate) mod rules;
pub(crate) mod settings_io;
pub(crate) mod sites;
pub(crate) mod unmerge;
pub(crate) mod words;

pub use claude_code::ClaudeCode;
pub use doctor::{Probe, rows_with};
pub use merge::Options;

/// An agent found on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The agent's configuration directory.
    pub dir: PathBuf,
    /// The file its hooks are registered in.
    pub settings: PathBuf,
}

/// One file a run may write, for the plan setup prints before it writes any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedWrite {
    /// The file.
    pub path: PathBuf,
    /// What is written into it.
    pub why: String,
}

/// What a registration or a removal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The file was written. One line per change, and what was found and left.
    Changed {
        file: PathBuf,
        changes: Vec<String>,
        notes: Vec<String>,
    },
    /// Nothing needed changing.
    Unchanged { file: PathBuf, notes: Vec<String> },
    /// Nothing was written, for the reason given.
    Refused { file: PathBuf, reason: String },
}

/// One doctor row about a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// How far it was proven.
    pub mark: Mark,
    /// The subject column.
    pub subject: &'static str,
    /// The state word.
    pub state: &'static str,
    /// What was found.
    pub detail: String,
    /// What to do about it, when anything.
    pub action: Option<String>,
}

/// Registering keyless with one agent.
pub trait Registration {
    /// The name `--agent` passes for it.
    fn agent(&self) -> &'static str;
    /// Whether this agent is on the machine: its config directory exists.
    /// Never a binary on `PATH`, and setup never creates the directory.
    fn detect(&self, paths: &SetupPaths) -> Option<Found>;
    /// Every file the run would touch, for the plan setup prints first.
    fn plan(&self, found: &Found) -> Vec<PlannedWrite>;
    /// Write the pointers naming `bin`, migrating what came before them, and
    /// record what was added in `receipt`.
    fn register(&self, found: &Found, bin: &Path, receipt: &mut Receipt) -> Outcome;
    /// Remove exactly what `receipt` records.
    fn unregister(&self, found: &Found, receipt: &Receipt) -> Outcome;
    /// What the registration in the agent's files comes to, for `bin`.
    fn doctor(&self, found: &Found, bin: &Path) -> Vec<Row>;
}

/// The binary a pointer names: the absolute path at which `PATH` finds
/// `keyless`, not its resolved target, so the unversioned link a package
/// manager keeps survives an upgrade; this running binary when `PATH` finds
/// none.
///
/// A relative `PATH` entry is skipped: it names a different file from every
/// directory the harness runs a hook in.
#[must_use]
pub fn pointer_binary(path: Option<&std::ffi::OsStr>, running: Option<PathBuf>) -> Option<PathBuf> {
    path.into_iter()
        .flat_map(std::env::split_paths)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(crate::NAME))
        .find(|candidate| candidate.is_file())
        .or(running)
}

/// Whether the settings file at `path` registers keyless on any event: a
/// pointer, a command that runs the binary otherwise, or the Python pack.
#[must_use]
pub fn registered(path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(json::Json::Object(doc)) = json::parse(&text) else {
        return false;
    };
    let Some((_, json::Json::Object(events))) = doc.iter().find(|(key, _)| key == "hooks") else {
        return false;
    };
    events.iter().any(|(_, groups)| match groups {
        json::Json::Array(groups) => sites::survey(groups)
            .iter()
            .any(|(_, handler, _)| *handler != pointer::Handler::Foreign),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::pointer_binary;

    #[test]
    fn the_pointer_names_the_path_path_finds_and_never_its_target() {
        let root = std::env::temp_dir().join(format!("keyless-pointer-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real = root.join("Cellar/keyless/1.2.3/bin");
        let link = root.join("bin");
        std::fs::create_dir_all(&real).expect("dir");
        std::fs::create_dir_all(&link).expect("dir");
        std::fs::write(real.join("keyless"), "").expect("write");
        std::os::unix::fs::symlink(real.join("keyless"), link.join("keyless")).expect("link");
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("dir");

        let path = std::env::join_paths([empty.clone(), link.clone()]).expect("join");
        assert_eq!(
            pointer_binary(Some(&path), None),
            Some(link.join("keyless"))
        );
        // A relative entry names nothing the harness can rely on.
        let relative = std::env::join_paths(["bin"]).expect("join");
        assert_eq!(
            pointer_binary(Some(&relative), Some(root.join("running"))),
            Some(root.join("running"))
        );
        assert_eq!(pointer_binary(None, None), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
