//! The rows under GUARDS for the binary's own pointers, and for a skill file
//! an older setup left: what [`crate::cmd::setup::register`] finds, printed in
//! this section's columns.

use std::io::{self, Write};

use crate::cmd::receipt::{Receipt, unchanged};
use crate::cmd::setup::register::{Found, Probe, rows_with};
use crate::cmd::setup::{Guards, guards};
use crate::cmd::status::{Mark, Style};
use crate::paths::SetupPaths;

use super::{HookEnv, print_row};
use crate::cmd::setup::register::Row;

/// The pointer rows, and the skill row. Returns how many are problems.
pub(in crate::cmd::doctor) fn report_pointers(
    setup: &SetupPaths,
    env: &HookEnv,
    style: Style,
    out: &mut dyn Write,
) -> io::Result<i32> {
    let receipt = Receipt::load(&setup.receipt).ok().flatten();
    let mut problems = 0;
    // Which engine decides matters only where keyless is registered; on a
    // machine with no entry there is no call for either engine to decide.
    if let Some(status) = &env.engines
        && crate::cmd::setup::register::registered(&setup.settings())
    {
        problems += super::engines::report_engines(status, style, out)?;
    }
    if let Some(bin) = &env.binary {
        let found = Found {
            dir: setup.claude_dir.clone(),
            settings: setup.settings(),
        };
        // A guard that lets the synthetic read through is doing its job when
        // it is switched off or only recording, and the `guards` row says so.
        let probe = Probe {
            run: env.probe && guards(setup) == Guards::Armed,
            recorded: receipt.as_ref().and_then(|r| r.claude.as_ref()),
        };
        for found_row in rows_with(&found, bin, env.home.as_deref(), probe) {
            problems += print_row(&found_row, style, out)?;
        }
    }
    if let Some(skill_row) = skill(setup, receipt.as_ref()) {
        problems += print_row(&skill_row, style, out)?;
    }
    Ok(problems)
}

/// A skill file at the path older setups wrote it to.
fn skill(setup: &SetupPaths, receipt: Option<&Receipt>) -> Option<Row> {
    let path = setup
        .claude_dir
        .join("skills")
        .join(crate::NAME)
        .join("SKILL.md");
    if !path.is_file() {
        return None;
    }
    let ours = receipt
        .and_then(|r| r.file(&path))
        .is_some_and(|record| unchanged(&path, &record.sha256));
    Some(if ours {
        Row {
            mark: Mark::Off,
            subject: "skill",
            state: "off",
            detail: format!(
                "{} is the skill file an older setup wrote. Every session now gets \
                 the guide from the binary",
                path.display()
            ),
            action: Some(format!("{} setup   removes it", crate::NAME)),
        }
    } else {
        Row {
            mark: Mark::Off,
            subject: "skill",
            state: "off",
            detail: format!(
                "{} is not what setup wrote. It duplicates the guide the binary gives \
                 every session and may contradict it; removing it is your call",
                path.display()
            ),
            action: None,
        }
    })
}
