//! KL-FILE on a shell command: the operands of every statement of every text
//! a local shell runs, in three views of each text, and then the statements
//! that print in each script file the call runs. The Python module's
//! `_bash_deny`, `_script_deny` and `_scan_statements`, rule for rule; the
//! reasoning behind each rule is written there.

use std::collections::HashSet;

use super::flatten::flatten_run_substitutions;
use super::needle::needle;
use super::statements::scan_statements;
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::cwdwalk::{Dirs, Walk, start_of};
use crate::hook::filetexts::{bind_names, printed_scripts};
use crate::hook::localtexts::{Kind, local_texts};
use crate::hook::pyos::{self, Host, Raised};
use crate::hook::secretpaths::Judge;
use crate::hook::shell::{expansion, strip_heredocs};
use crate::hook::vaultscan::Use;
use crate::hook::verdict::Opinion;

/// `_VIEW_OF`: what each kind of text is called in a refusal.
fn view_of(kind: Option<Kind>) -> &'static str {
    match kind {
        Some(Kind::Call) | None => "the command as written",
        Some(Kind::Substitution) => "the body of a `$( … )` command substitution",
        Some(Kind::ShellCode) => "the code handed to a shell (`-c` or `eval`)",
        Some(Kind::Fed) => "the here-document fed to a shell",
    }
}

/// The deny for a shell command that reads a protected file, or `None`.
///
/// # Errors
///
/// Where Python's raises: a ported path function, on its own terms.
pub fn bash_deny(call: &Call, cfg: &Config, host: &Host) -> Result<Option<Opinion>, Raised> {
    let cmd = call.command.as_str();
    if pyos::strip(cmd).is_empty() {
        return Ok(None);
    }
    // Every text a local shell runs, and three views of each: as written, its
    // literal assignments expanded, its substitutions flattened. Heredoc bodies
    // are blanked before any view is derived; one a local shell is FED arrives
    // as a text of its own. Each view is labelled, because which one fired is
    // half of the answer to "was this operand ever a path".
    let start = start_of(&call.cwd, host)?;
    // One judge for the whole call: the views repeat each other's statements,
    // and an operand's answer from a directory does not change between them.
    let mut judge = Judge::new(&cfg.protected, &cfg.allowed, host);
    let mut seen: HashSet<(String, Dirs)> = HashSet::new();
    for item in local_texts(cmd, &start, host)? {
        let base = strip_heredocs(&item.text);
        let walk = Walk::new(&base, &item.cwds, host)?;
        let flat = flatten_run_substitutions(&base);
        // `None` when it outgrew its bound, and then KL-RUNNER refuses the call.
        let expanded = expansion(&base).unwrap_or_else(|| base.clone());
        let place = view_of(item.kind);
        let whole = if item.kind == Some(Kind::Call) {
            "the command"
        } else {
            place
        };
        // An expansion moves every offset after it, so that view walks itself.
        // The flattened view keeps every offset, and reads its directories off
        // the text it came from.
        let views = [
            (place.to_owned(), base.clone(), true),
            (
                format!("{whole} with its local variable assignments expanded"),
                expanded,
                false,
            ),
            (
                format!("{whole} with its `$( … )` substitutions flattened"),
                flat,
                true,
            ),
        ];
        for (label, text, walked) in views {
            if !seen.insert((text.clone(), item.cwds.clone())) {
                continue;
            }
            let own;
            let dirs = if walked {
                &walk
            } else {
                own = Walk::new(&text, &item.cwds, host)?;
                &own
            };
            if let Some(hit) = scan_statements(&text, cfg, dirs, &label, None, &mut judge, host)? {
                return Ok(Some(hit));
            }
        }
    }
    script_deny(call, cfg, &start, &mut judge, host)
}

/// `_script_deny`: the same read, written into a script FILE this call runs.
/// Only a statement that PRINTS is judged, and only for a program known to
/// print the files it names.
fn script_deny(
    call: &Call,
    cfg: &Config,
    start: &Dirs,
    judge: &mut Judge<'_>,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    for (script, texts) in printed_scripts(call, cfg, &|| needle(cfg), start, Use::Fresh, host)? {
        let bind = bind_names(&script.text);
        let label = format!(
            "the script {}, which this call runs and which prints it",
            script.path
        );
        for item in &texts {
            let walk = Walk::new(&item.text, &item.cwds, host)?;
            if let Some(hit) =
                scan_statements(&item.text, cfg, &walk, &label, Some(&bind), judge, host)?
            {
                return Ok(Some(hit));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "../file_read_bash_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "../file_read_where_tests.rs"]
mod where_tests;
