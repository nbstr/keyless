//! Which FILES a command line runs as shell, read so their statements can be
//! scanned.
//!
//! The grammar's `command_texts` answers which texts inside a tool call are
//! command lines. A script file is not in the call: `bash deploy.sh` carries
//! the word `deploy.sh`, and the shell then runs whatever that file says. A
//! gate that scans only the call is walked past by writing the act into a file
//! first. So this names the statements that hand the shell a FILE to run,
//! resolves the file against the call's working directory, and returns its
//! text for the same scan the call gets:
//!
//! ```text
//! bash|sh|zsh|dash|ksh|fish … FILE      the interpreter's script operand
//! ./FILE, dir/FILE, /abs/FILE           a path run directly: a shell script by
//!                                       its `#!` line, or a text file with none
//! source FILE, . FILE                   read into the running shell
//! bash < FILE, cat FILE | bash          the script arrives on stdin
//! make, npm|pnpm|yarn|bun run           [`manifests`]
//! ```
//!
//! `cd`/`pushd` to a literal directory moves the base later relative paths
//! resolve against. A file the call WRITES and also runs is recorded in
//! [`Reading::unread`], and KL-RUNNER refuses on it: the hook reads before the
//! call, so it would see the file as it was. Only the call's OWN statements
//! count as writes.
//!
//! This is `hooks/keyless_hooks/scripts.py` and `manifests.py`, ported function
//! for function and held to them by `tests/hook_parity.rs`.
//!
//! debt: only KL-VAULT and KL-RUNNER read through these files. KL-FILE, KL-ENV
//!       and KL-SWITCH still scan the tool call alone, so a reader, a dump or
//!       the off switch written into a script by an earlier call runs unseen.
//!       Tracked: nbstr/keyless#117. A function the read scripts DEFINE and
//!       never call is scanned as if run, so a library defining an unused
//!       runner function refuses every script that sources it.
//!       Upgrade trigger: #117 picked up, or a replayed session refused on an
//!       uncalled function.

mod admit;
mod arguments;
mod comments;
mod heads;
mod make;
mod manifests;
mod operands;
mod outputs;
mod script_dir;
mod written;

pub use admit::Reading;
pub use comments::blank_comments;
pub use operands::{ShellOperand, shell_operand, statements_before};

use admit::admit;
use manifests::{NPM_HEADS, make_lines, npm_lines};
use operands::{piped_from_cat, positionals, raw_head, stdin_file};
use script_dir::script_dir;
use written::{Stmt, Writers};

use std::collections::HashSet;

use arguments::arguments;
use heads::Heads;

use super::cwdwalk::{MOVERS, cwds as walk_cwds};
use super::pyos::{Host, Raised};
use super::scriptpaths::resolve;
use super::shell::text::{py_strip, sub};
use super::shell::{head_of, statement_spans, stripped};

/// Interpreters whose script operand is a SHELL script. A language of its own,
/// `python3 x.py`, is out: its statements are not shell.
pub const SHELLS: &[&str] = &[
    "bash", "sh", "zsh", "dash", "ksh", "mksh", "yash", "fish", "csh", "tcsh", "rbash",
];

/// One text a statement hands the shell: the text, where it was read from,
/// and the directory it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub text: String,
    pub origin: String,
    pub cwd: String,
}

/// What every statement of one text is read against: the text, its stripped
/// view, its statements, the statement before each, and the statements whose
/// words are only arguments.
struct Text<'t> {
    text: &'t str,
    view: &'t str,
    spans: &'t [(usize, usize)],
    before: &'t [Option<usize>],
    argument_only: &'t HashSet<usize>,
}

/// `_operands`: `(word, run by path)` for each file this statement hands the
/// shell. A path-shaped head is no program where the statement's words are
/// arguments ([`arguments`]).
fn operands<'a>(t: &Text<'a>, idx: usize, stmt: &'a str, head: &str) -> Vec<(&'a str, bool)> {
    if SHELLS.contains(&head) {
        return match shell_operand(stmt) {
            ShellOperand::File(word) => vec![(word, false)],
            ShellOperand::Inline(word) => vec![(word, true)],
            ShellOperand::None => Vec::new(),
            ShellOperand::Stdin => match stdin_file(stmt) {
                Some(file) => vec![(file, false)],
                None => piped_from_cat(t.text, t.view, t.spans, t.before, idx)
                    .into_iter()
                    .map(|w| (w, false))
                    .collect(),
            },
        };
    }
    if head == "source" || head == "." {
        return positionals(stmt)
            .first()
            .map(|w| vec![(*w, false)])
            .unwrap_or_default();
    }
    let raw = raw_head(stmt);
    if raw.contains('/') && !t.argument_only.contains(&idx) {
        vec![(raw, true)]
    } else {
        Vec::new()
    }
}

/// `scripts_in`: every file `text` hands the shell to run, one level only; the
/// caller feeds each result back through its own scan and applies the depth
/// bound.
///
/// `outer` is false for a text read out of a script file: the write-then-run
/// refusal applies to the tool call's OWN statements, because a script that
/// writes a file and later runs it was read whole before anything ran.
/// `origin` is the path the text was read from, which makes `$(dirname "$0")`
/// and its siblings a literal directory. `cwds` are the directories `text`
/// starts in: a string run after a `cd` starts where that `cd` left it. A `cd`
/// can fail, and the shell then
/// runs the script beside where it stood, so each statement is read in every
/// directory [`crate::hook::cwdwalk`] says it may run in.
///
/// # Errors
///
/// Where the Python module raises: resolving `~` with no home to resolve it to.
pub fn scripts_in(
    text: &str,
    cwds: &[String],
    reading: &mut Reading,
    outer: bool,
    origin: Option<&str>,
    host: &Host,
) -> Result<Vec<Found>, Raised> {
    let mut out = Vec::new();
    if py_strip(text).is_empty() {
        return Ok(out);
    }
    let text = script_dir(text, origin);
    let text = text.as_str();
    let view = stripped(text);
    let spans = statement_spans(text);
    // Computed whole first, because a write AFTER the run in the text can
    // still be a write BEFORE it in time (`bash x.sh & cat > x.sh <<EOF …`).
    let walk = walk_cwds(text, cwds, host)?;
    let stmts: Vec<Stmt<'_>> = spans
        .iter()
        .zip(walk)
        .map(|(&(start, end), ats)| {
            let stmt = sub(text, start, end);
            Stmt {
                text: stmt,
                head: head_of(stmt),
                cwds: ats,
            }
        })
        .collect();
    let call = reading.call.clone();
    let heads = Heads::new(&call, text, stmts.iter().map(|s| s.head.as_str()));
    let mut writers = Writers::new(text, &stmts, &spans, &heads);
    let argument_only = arguments(text, &view, &spans, &stmts, &heads);
    let before = statements_before(&spans);
    let reader = Text {
        text,
        view: &view,
        spans: &spans,
        before: &before,
        argument_only: &argument_only,
    };
    for (idx, stmt) in stmts.iter().enumerate() {
        let head = stmt.head.as_str();
        if head.is_empty() || MOVERS.contains(&head) {
            continue;
        }
        let manifest = head == "make" || NPM_HEADS.contains(&head);
        let found = if manifest {
            Vec::new()
        } else {
            operands(&reader, idx, stmt.text, head)
        };
        for at in &stmt.cwds {
            if head == "make" {
                out.extend(make_lines(stmt.text, at, host)?);
            } else if NPM_HEADS.contains(&head) {
                out.extend(npm_lines(stmt.text, head, at, host)?);
            }
            for &(word, by_path) in &found {
                let Some(path) = resolve(word, at, host)? else {
                    continue;
                };
                if outer && writers.write(idx, &path, by_path, host)? {
                    reading.refuse(&path, "written");
                    continue;
                }
                if let Some(body) = admit(&path, reading, by_path)
                    && !py_strip(&body).is_empty()
                {
                    out.push(Found {
                        text: body,
                        origin: path,
                        cwd: at.clone(),
                    });
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
