//! Cargo's own record of what a binary was built from.
//!
//! `cargo build` leaves `<binary>.d` beside each binary, naming every file that
//! is an input to it. A test module under `src/` is not in it, whatever the file
//! is called, so this is what tells such a file from the program's.
//!
//! # When it is not believed
//!
//! Leaving a file out on a wrong record would call a stale binary current, so
//! any doubt gives no record, and then every file is compared:
//!
//! - **Older than the binary.** `cargo test` relinks the binary and does not
//!   write the record, so a module added in between is in the one and not in the
//!   other. `cargo build` writes it after linking, every time.
//! - **Naming nothing in this tree**, which is what two checkouts sharing a
//!   target directory leave, or **by relative path** (`dep-info-basedir`).
//! - **Naming a file the walk does not meet**, one moved or spelled in another
//!   case. [`super`] sees that, since it does the walking.
//!
//! # Why an installed copy has none
//!
//! The tree's own `target/` may hold a record, but of another build: a file
//! behind `cfg(debug_assertions)` or a feature is in a binary installed from one
//! build and absent from the record of the next. Only the record beside the
//! binary is about that binary.

// debt: two builds of one profile share `<binary>` and its record, and
//       `cargo test` can put an older one of them back beside a newer record.
//       They have the same sources only while no feature chooses between
//       modules, and this crate has no features.
//       Upgrade trigger: `Cargo.toml` gains a `[features]` table.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The files under `src` that `binary`, linked at `built`, was built from, or
/// `None` when no record says so.
pub(super) fn inputs(binary: &Path, built: SystemTime, src: &Path) -> Option<BTreeSet<PathBuf>> {
    // Through a link on `PATH`, to where cargo put the binary.
    let record = binary.canonicalize().ok()?.with_extension("d");
    if super::modified(&record).ok()? < built {
        return None;
    }
    let text = std::fs::read_to_string(&record).ok()?;
    let (_, listed) = text.lines().next()?.split_once(": ")?;
    // A space inside a path is written `\ `.
    let listed: Vec<PathBuf> = listed
        .replace("\\ ", "\0")
        .split_whitespace()
        .map(|path| PathBuf::from(path.replace('\0', " ")))
        .collect();
    if listed.iter().any(|path| path.is_relative()) {
        return None;
    }
    let inputs: BTreeSet<PathBuf> = listed
        .into_iter()
        .filter(|path| path.starts_with(src))
        .collect();
    (!inputs.is_empty()).then_some(inputs)
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
