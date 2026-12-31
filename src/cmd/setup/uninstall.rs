//! `keyless uninstall`: removing exactly what setup recorded putting there,
//! and nothing a person wrote.

use std::io::{self, Write};

use crate::cmd::receipt::{Receipt, unchanged};

use super::super::status::{Mark, heading, note, row, verbatim};
use super::register::{Found, Outcome, Registration};
use super::{SUBJECT, SetupRequest};

/// Take back exactly what setup created.
///
/// The whole verb is a walk over the receipt. Nothing is matched by name,
/// nothing is matched against a shipped list, and nothing is removed that setup
/// did not record putting there. What it deliberately keeps is stated on screen
/// every time: a tool that removes your record of what it did while removing
/// itself is doing something worse than leaving a file behind.
///
/// # Errors
///
/// A write failure on `out`, or on a file the receipt named.
pub fn uninstall(
    request: &SetupRequest<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> io::Result<i32> {
    let style = request.style;
    let receipt = match Receipt::load(&request.setup.receipt) {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            heading(out, style, "UNINSTALL")?;
            row(
                out,
                style,
                Mark::Off,
                "receipt",
                SUBJECT,
                "off",
                &format!(
                    "{} does not exist, so this machine has no record of a setup \
                     run. Nothing was removed.",
                    request.setup.receipt.display()
                ),
            )?;
            note(
                out,
                style,
                "Entries written by hand are removed by hand. Nothing here guesses at \
                 entries it did not write.",
            )?;
            return Ok(0);
        }
        Err(problem) => {
            writeln!(err, "{}: {problem}", crate::NAME)?;
            return Ok(1);
        }
    };

    heading(out, style, "UNINSTALL")?;
    let mut problems = 0;

    if receipt.claude.is_some() {
        problems += remove_claude(request, &receipt, out)?;
    }

    for record in &receipt.files {
        if !record.remove_on_uninstall {
            row(
                out,
                style,
                Mark::Off,
                "kept",
                SUBJECT,
                "off",
                &format!("{}   yours, not ours", record.path.display()),
            )?;
            continue;
        }
        if !record.path.exists() {
            row(
                out,
                style,
                Mark::Proven,
                "gone",
                SUBJECT,
                "proven",
                &format!("{}   already removed", record.path.display()),
            )?;
            continue;
        }
        if unchanged(&record.path, &record.sha256) {
            std::fs::remove_file(&record.path)?;
            // Only a directory this file was alone in, and only if empty. A
            // `remove_dir_all` here would take a sibling somebody else put there.
            if let Some(parent) = record.path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            row(
                out,
                style,
                Mark::Proven,
                "removed",
                SUBJECT,
                "proven",
                &record.path.display().to_string(),
            )?;
        } else {
            row(
                out,
                style,
                Mark::Off,
                "kept",
                SUBJECT,
                "off",
                &format!(
                    "{}   edited since setup wrote it, so it is yours now",
                    record.path.display()
                ),
            )?;
        }
    }

    std::fs::remove_file(&request.setup.receipt)?;

    heading(out, style, "DELIBERATELY LEFT BEHIND")?;
    verbatim(
        out,
        style,
        &format!(
            "{}   your store configuration",
            request.paths.config.display()
        ),
    )?;
    verbatim(
        out,
        style,
        &format!(
            "{}   the record of what was asked for",
            request.paths.audit.display()
        ),
    )?;
    verbatim(
        out,
        style,
        &format!(
            "{}   your own guard settings",
            request.setup.hooks_config.display()
        ),
    )?;
    note(
        out,
        style,
        "Your store sessions are untouched: an Infisical login, a 1Password sign-in \
         and a Proton session are credentials of yours, and removing a tool is not \
         a reason to invalidate them.",
    )?;
    note(
        out,
        style,
        "The binaries are removed the way they were placed — `cargo uninstall \
         keyless`, or `install/uninstall.sh --commit` for a daemon install.",
    )?;
    Ok(i32::from(problems > 0))
}

/// Take the pointers and permission rules the receipt records back out of the
/// settings file it names.
fn remove_claude(
    request: &SetupRequest<'_>,
    receipt: &Receipt,
    out: &mut dyn Write,
) -> io::Result<u32> {
    let style = request.style;
    let registration = request.registration();
    let found = Found {
        dir: request.setup.claude_dir.clone(),
        settings: request.setup.settings(),
    };
    match registration.unregister(&found, receipt) {
        Outcome::Changed { file, changes, .. } => {
            row(
                out,
                style,
                Mark::Proven,
                "guards",
                SUBJECT,
                "proven",
                &format!("removed from {}", file.display()),
            )?;
            for change in changes {
                verbatim(out, style, &change)?;
            }
            Ok(0)
        }
        Outcome::Unchanged { file, notes } => {
            row(
                out,
                style,
                Mark::Proven,
                "guards",
                SUBJECT,
                "proven",
                &format!("{}: {}", file.display(), notes.join("; ")),
            )?;
            Ok(0)
        }
        Outcome::Refused { file, reason } => {
            row(
                out,
                style,
                Mark::Broken,
                "guards",
                SUBJECT,
                "broken",
                &format!("{}: {reason}. Nothing was removed from it", file.display()),
            )?;
            Ok(1)
        }
    }
}
