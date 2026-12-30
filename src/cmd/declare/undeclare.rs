//! `keyless undeclare`: take one declaration out of the config.

use std::io::{self, Write};
use std::path::Path;

use crate::NAME;
use crate::shown::shown_request;

use super::change::render;
use super::name::name_problem;
use super::opened::Opened;
use super::{EXIT_CONFIG, EXIT_DATA, EXIT_IO, EXIT_USAGE, Outcome};

/// Remove one declaration. The value in its store is not touched.
///
/// # Errors
///
/// Only when `out` or `notes` cannot be written; see [`declare`].
pub fn undeclare(
    config: &Path,
    name: &str,
    out: &mut dyn Write,
    notes: &mut dyn Write,
) -> io::Result<Outcome> {
    if let Some(problem) = name_problem(name) {
        writeln!(notes, "{NAME}: {problem}")?;
        return Ok(Outcome::refused(EXIT_USAGE, "refused-name"));
    }
    let opened = match Opened::open(config, notes)? {
        Ok(opened) => opened,
        Err(outcome) => return Ok(outcome),
    };
    let mut document = opened.document.clone();

    let Some(old) = document.remove(name) else {
        writeln!(
            notes,
            "{NAME}: `{}` is not declared in {}, so there is nothing to remove. `{NAME} items` \
             lists what is.",
            shown_request(name),
            opened.target.display()
        )?;
        return Ok(Outcome::refused(EXIT_DATA, "refused-absent"));
    };
    let was = Some(render(&old));
    let outcome = |exit_code, decision| Outcome {
        exit_code,
        decision,
        was: was.clone(),
        now: None,
    };
    if let Err(problem) = document.config() {
        writeln!(notes, "{NAME}: {problem}")?;
        return Ok(outcome(EXIT_CONFIG, "refused-config"));
    }
    let backup = match opened.write(&document) {
        Ok(backup) => backup,
        Err(error) => {
            writeln!(
                notes,
                "{NAME}: could not write {}: {error}. The config is unchanged.",
                opened.target.display()
            )?;
            return Ok(outcome(EXIT_IO, "write-failed"));
        }
    };
    writeln!(
        out,
        "undeclared\t{name}\t{}",
        was.as_deref().unwrap_or_default()
    )?;
    if let Some(backup) = backup {
        writeln!(out, "backup\t{}", backup.display())?;
    }
    Ok(outcome(0, "undeclared"))
}
