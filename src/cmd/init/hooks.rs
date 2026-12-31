//! The GUARDS step: whether keyless is registered with Claude Code, and
//! registering it.
//!
//! `--hooks` is the same registration `keyless setup` performs, through
//! [`crate::cmd::setup::register`], into the settings file the one path rule
//! resolves, and recorded in the same receipt, so `keyless uninstall` takes it
//! back exactly. Setup is the verb that does everything; this is the narrower
//! one that does this alone.

use std::io::{self, Write};

use super::InitRequest;
use crate::cmd::receipt::Receipt;
use crate::cmd::setup::register::{
    ClaudeCode, Options, Outcome, Registration, pointer_binary, registered,
};
use crate::cmd::status::{Mark, action, heading, row, verbatim};
use crate::paths::SetupPaths;

/// The GUARDS row, and the registration when it was asked for.
pub(super) fn report_hooks(
    request: &InitRequest<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> io::Result<()> {
    let style = request.style;
    heading(out, style, "GUARDS")?;
    let paths = SetupPaths::discover();
    let settings = paths.settings();

    if registered(&settings) && !request.install_hooks {
        row(
            out,
            style,
            Mark::Proven,
            "hooks",
            9,
            "proven",
            &format!("keyless is registered in {}", settings.display()),
        )?;
        return Ok(());
    }

    if !request.install_hooks {
        row(
            out,
            style,
            Mark::NotSetUp,
            "hooks",
            9,
            "absent",
            "nothing registered, so nothing refuses a command that would print a credential",
        )?;
        action(
            out,
            style,
            &format!(
                "{} init --hooks   merges the pointers in, keeping everything already there",
                crate::NAME
            ),
        )?;
        return Ok(());
    }

    let registration = ClaudeCode::new(
        Options {
            restore: false,
            with_guide: true,
        },
        crate::paths::home(),
    );
    let Some(found) = registration.detect(&paths) else {
        row(
            out,
            style,
            Mark::NotSetUp,
            "hooks",
            9,
            "absent",
            &format!(
                "{} does not exist, so there is no agent harness here to register \
                 keyless in. Nothing was written.",
                paths.claude_dir.display()
            ),
        )?;
        return Ok(());
    };
    let mut receipt = match Receipt::load(&paths.receipt) {
        Ok(found) => found.unwrap_or_default(),
        Err(problem) => {
            row(
                out,
                style,
                Mark::Broken,
                "hooks",
                9,
                "broken",
                &problem.to_string(),
            )?;
            writeln!(
                err,
                "{}: that file records what setup created. Nothing is registered over \
                 a record that cannot be read — move it aside to start fresh.",
                crate::NAME
            )?;
            return Ok(());
        }
    };
    let path = std::env::var_os("PATH");
    let Some(bin) = pointer_binary(path.as_deref(), std::env::current_exe().ok()) else {
        row(
            out,
            style,
            Mark::Broken,
            "hooks",
            9,
            "broken",
            "neither PATH nor this process says where the keyless binary is",
        )?;
        return Ok(());
    };
    match registration.register(&found, &bin, &mut receipt) {
        Outcome::Changed { file, changes, .. } => {
            receipt.save(&paths.receipt)?;
            row(
                out,
                style,
                Mark::Proven,
                "hooks",
                9,
                "proven",
                &format!("registered in {}, naming {}", file.display(), bin.display()),
            )?;
            for change in changes {
                verbatim(out, style, &change)?;
            }
        }
        Outcome::Unchanged { file, .. } => {
            receipt.save(&paths.receipt)?;
            row(
                out,
                style,
                Mark::Proven,
                "hooks",
                9,
                "proven",
                &format!("{}: nothing to do (already registered)", file.display()),
            )?;
        }
        Outcome::Refused { file, reason } => {
            row(
                out,
                style,
                Mark::Broken,
                "hooks",
                9,
                "broken",
                &format!("{}: {reason}", file.display()),
            )?;
        }
    }
    Ok(())
}
