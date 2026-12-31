//! The agent skill file older setups wrote, and the step that retires it.
//!
//! The guide now reaches every session from the binary, through the
//! `SessionStart` pointer, so a skill file is a second copy that can drift
//! from it (ADR 0006). A file the receipt records with the digest it still has
//! was written by setup and changed by nobody: it is removed with its receipt
//! row. Any other file at that path is somebody's, and it is left exactly as
//! it is, with a note that it duplicates what the binary gives every session.

use std::io::{self, Write};
use std::path::PathBuf;

use crate::cmd::receipt::{Receipt, unchanged};
use crate::paths::SetupPaths;

use super::super::status::{Mark, heading, note, row};
use super::{SUBJECT, SetupRequest};

/// Where older setups put the agent instructions.
pub(super) fn skill_file(setup: &SetupPaths) -> PathBuf {
    setup
        .claude_dir
        .join("skills")
        .join(crate::NAME)
        .join("SKILL.md")
}

/// Remove a skill file setup wrote, or report one somebody owns.
pub(super) fn step_skill(
    request: &SetupRequest<'_>,
    out: &mut dyn Write,
    receipt: &mut Receipt,
) -> io::Result<u32> {
    let style = request.style;
    let path = skill_file(request.setup);
    let recorded = receipt.file(&path).cloned();

    if !path.exists() {
        // Removed by hand since setup wrote it: nothing is left to take back.
        if recorded.is_some() {
            receipt.files.retain(|record| record.path != path);
        }
        return Ok(0);
    }

    heading(out, style, "AGENT INSTRUCTIONS")?;
    if let Some(record) = recorded
        && unchanged(&path, &record.sha256)
    {
        std::fs::remove_file(&path)?;
        // Only a directory the file was alone in. A `remove_dir_all` here would
        // take a sibling somebody else put there.
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        receipt.files.retain(|record| record.path != path);
        row(
            out,
            style,
            Mark::Proven,
            "skill",
            SUBJECT,
            "proven",
            &format!(
                "removed {}, which setup wrote. Every session now gets the guide from \
                 the binary itself",
                path.display()
            ),
        )?;
        return Ok(0);
    }

    row(
        out,
        style,
        Mark::Off,
        "skill",
        SUBJECT,
        "off",
        &format!(
            "{} is not what setup wrote, so it is left exactly as it is",
            path.display()
        ),
    )?;
    note(
        out,
        style,
        &format!(
            "it duplicates the guide the binary gives every session, and may \
             contradict it once either changes. Removing it is your call; `{} guide` \
             prints the current text",
            crate::NAME
        ),
    )?;
    Ok(0)
}
