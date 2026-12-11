//! The agent instructions `keyless setup` installs, and the step that puts
//! them in place without overwriting a copy somebody edited.

use std::io::{self, Write};
use std::path::PathBuf;

use crate::cmd::receipt::{FileRecord, Receipt, digest_of};
use crate::paths::SetupPaths;

use super::super::status::{Mark, heading, row};
use super::{SUBJECT, SetupRequest};

mod text;
use text::SKILL;

/// The agent instructions without the skill frontmatter: what `keyless guide`
/// prints and what a session-start hook hands the agent.
///
/// The same constant the skill file is written from, so the two cannot
/// disagree while both exist.
pub(super) fn guide_body() -> &'static str {
    SKILL
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .map_or(SKILL, |(_, body)| body.trim_start_matches('\n'))
}

/// Where the agent instructions live.
pub(super) fn skill_file(setup: &SetupPaths) -> PathBuf {
    setup
        .claude_dir
        .join("skills")
        .join(crate::NAME)
        .join("SKILL.md")
}

/// Write the agent instructions, or leave a file somebody else has taken over.
pub(super) fn step_skill(
    request: &SetupRequest<'_>,
    out: &mut dyn Write,
    receipt: &mut Receipt,
) -> io::Result<u32> {
    let style = request.style;
    heading(out, style, "AGENT INSTRUCTIONS")?;
    let path = skill_file(request.setup);

    if !request.setup.claude_dir.is_dir() {
        row(
            out,
            style,
            Mark::Off,
            "skill",
            SUBJECT,
            "off",
            "no agent harness here, so there is nothing that would load them.",
        )?;
        return Ok(0);
    }

    let wanted = digest_of(SKILL.as_bytes());
    if path.exists() {
        let current = std::fs::read(&path).map(|bytes| digest_of(&bytes)).ok();
        if current.as_deref() == Some(wanted.as_str()) {
            row(
                out,
                style,
                Mark::Proven,
                "skill",
                SUBJECT,
                "proven",
                &format!("{} is already what this version installs", path.display()),
            )?;
            return Ok(0);
        }
        let ours = receipt
            .file(&path)
            .is_some_and(|record| current.as_deref() == Some(record.sha256.as_str()));
        if !ours {
            // Somebody edited it, or wrote their own. Either way it is theirs
            // now, and replacing it would delete work with no way back.
            row(
                out,
                style,
                Mark::Off,
                "skill",
                SUBJECT,
                "off",
                &format!(
                    "{} exists and is not what setup wrote. It is left exactly as \
                     it is; nothing here overwrites a file somebody edited.",
                    path.display()
                ),
            )?;
            return Ok(0);
        }
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let created = !path.exists();
    std::fs::write(&path, SKILL)?;
    receipt.record_file(FileRecord {
        path: path.clone(),
        created,
        sha256: wanted,
        remove_on_uninstall: true,
    });
    row(
        out,
        style,
        Mark::Proven,
        "skill",
        SUBJECT,
        "proven",
        &path.display().to_string(),
    )?;
    Ok(0)
}
