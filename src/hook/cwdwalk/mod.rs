//! Which directory each statement of a command runs in.
//!
//! `cd ~/.aws && cat credentials` reads `~/.aws/credentials`, and nothing in it
//! spells that path. The answer is a LIST of directories, because a `cd` can
//! fail:
//!
//! ```text
//! cd X && next      X: `next` runs there or not at all
//! cd X; next        X, then where the call already was, when X is missing
//! cd X && a; next   the same: `next` runs whether or not the `cd` worked
//! ! cd X && next    both again: here `next` runs when the `cd` did NOT work
//! cd "$X"; next     unchanged: a directory this cannot name moves nothing
//! ( cd X ); next    unchanged: a subshell's directory ends with it
//! cd X | next       unchanged: a pipeline stage runs in a subshell
//! ```
//!
//! `cd -` and `popd` return to a directory this walk saw. Each `cd` that can
//! fail doubles the places a relative path after it can lead, so the list is
//! cut to [`MAX_DIRS`], keeping where every `cd` succeeded, where the call
//! started, and where the disk says the shell stands now. This is
//! `hooks/keyless_hooks/cwdwalk.py`. The vault family's script reader, KL-FILE
//! and the readers of local and printed texts call it.
//!
//! debt: past `MAX_DIRS`, a directory is not judged when only a mix of
//!       failures leads there AND the disk does not show it yet. A `cd` inside
//!       a function body is followed where the body is WRITTEN, `CDPATH` is not
//!       read, and a program's own directory option (`env -C DIR`, `git -C
//!       DIR`) moves nothing.
//!       Upgrade trigger: a replayed session reads a protected file through one.

mod moves;
mod walk;

use moves::{Shell, bounded, moved};
pub use walk::Walk;

use super::pyos::{Host, Raised, isabs};
use super::shell::text::{py_strip, sub};
use super::shell::{Starts, head_of, head_readings, statement_spans, stripped};

/// The statements that move the shell.
pub const MOVERS: &[&str] = &["cd", "pushd", "popd"];

/// How many directories one statement is judged against at most.
pub const MAX_DIRS: usize = 8;

/// Directories, `""` standing for one that cannot be named.
pub type Dirs = Vec<String>;

/// `start_of`: the directory a tool call starts in, as the one-entry list a
/// walk takes: its `cwd` when that is absolute, this process's otherwise.
///
/// # Errors
///
/// Where `os.getcwd()` raises.
pub fn start_of(cwd: &str, host: &Host) -> Result<Dirs, Raised> {
    if !cwd.is_empty() && isabs(cwd) {
        return Ok(vec![cwd.to_owned()]);
    }
    Ok(vec![host.getcwd()?.to_owned()])
}

/// `Walk(text, start).cwds`: for each of `statement_spans(text)`, the
/// directories it may run in.
///
/// # Errors
///
/// Where resolving a path raises.
pub fn cwds(text: &str, start: &[String], host: &Host) -> Result<Vec<Dirs>, Raised> {
    Ok(walk(text, start, host)?.1)
}

/// `statement_spans(text)`, and parallel to it the directories each statement
/// may run in.
pub type Walked = (Vec<(usize, usize)>, Vec<Dirs>);

/// `Walk(text, start)`: `statement_spans(text)`, and parallel to it the
/// directories each statement may run in.
///
/// # Errors
///
/// Where resolving a path raises.
pub fn walk(text: &str, start: &[String], host: &Host) -> Result<Walked, Raised> {
    let spans = statement_spans(text);
    if !MOVERS.iter().any(|m| text.contains(m)) {
        let cwds = vec![start.to_vec(); spans.len()];
        return Ok((spans, cwds));
    }
    let cwds = follow(text, &spans, start, host)?;
    Ok((spans, cwds))
}

/// `Walk(text, start)` as [`crate::hook::shell::command_texts_in`] reads it:
/// the byte offset each statement of `text` starts at, with the directories it
/// may run in, and nothing when no statement moves the shell, so every offset
/// runs in `start`. [`crate::hook::shell::executed::place_at`] is its `at`.
///
/// # Errors
///
/// Where resolving a path raises.
pub fn starts(text: &str, start: &[String], host: &Host) -> Result<Starts<Dirs>, Raised> {
    if !MOVERS.iter().any(|m| text.contains(m)) {
        return Ok(Vec::new());
    }
    let spans = statement_spans(text);
    let walked = follow(text, &spans, start, host)?;
    Ok(spans.iter().map(|&(a, _)| a).zip(walked).collect())
}

fn follow(
    text: &str,
    spans: &[(usize, usize)],
    start: &[String],
    host: &Host,
) -> Result<Vec<Dirs>, Raised> {
    let view = stripped(text);
    let mut shell = Shell {
        here: start.to_vec(),
        now: start.last().cloned().unwrap_or_default(),
        before: None,
        stack: Vec::new(),
        missed: Vec::new(),
    };
    let mut outer: Vec<Shell> = Vec::new();
    let mut out = Vec::with_capacity(spans.len());
    let mut pos = 0usize;
    let mut ended = 0usize;
    for (idx, &(a, b)) in spans.iter().enumerate() {
        let gap = if pos < a { sub(&view, pos, a) } else { "" };
        let mut negated = gap.contains('!');
        for c in gap.chars() {
            if c == '(' {
                outer.push(shell.clone());
            } else if c == ')'
                && let Some(prev) = outer.pop()
            {
                shell = prev;
            }
        }
        pos = pos.max(a);
        out.push(shell.here.clone());
        // Other readings of a statement run in the same directory and move
        // nothing.
        if a < ended {
            continue;
        }
        ended = b;
        let joined = joined(&view, spans, idx);
        let stmt = sub(text, a, b);
        let head = head_of(stmt);
        if MOVERS.contains(&head.as_str()) && joined != "|" && joined != "&" {
            // `time ! cd X` holds its negation behind the first word.
            negated = negated || head_start(stmt).is_some_and(|s| sub(stmt, 0, s).contains('!'));
            shell = moved(&shell, stmt, &head, joined == "&&" && !negated, host)?;
        }
        if !shell.missed.is_empty() && matches!(joined, ";" | "||" | "&") {
            // The `&&` list is over, and what follows runs whether or not the
            // `cd` that opened it worked.
            shell = Shell {
                here: bounded(&shell.here, &shell.now, &shell.missed),
                now: shell.now.clone(),
                before: shell.before.clone(),
                stack: shell.stack.clone(),
                missed: Vec::new(),
            };
        }
    }
    Ok(out)
}

/// The byte offset of the statement's first head reading's command word.
fn head_start(stmt: &str) -> Option<usize> {
    head_readings(stmt).first()?.head.as_ref().map(|w| w.start)
}

/// `_joined`: the operator between the statement at `idx` and the next one,
/// or `""` when only a bracket or a keyword separates them.
fn joined(view: &str, spans: &[(usize, usize)], idx: usize) -> &'static str {
    let Some(&(_, end)) = spans.get(idx) else {
        return "";
    };
    let mut k = idx + 1;
    while spans.get(k).is_some_and(|&(a, _)| a < end) {
        k += 1;
    }
    let sep = spans.get(k).map_or("", |&(a, _)| sub(view, end, a));
    let lead = py_strip(sep);
    for op in ["&&", "||", "|", "&"] {
        if lead.starts_with(op) {
            return op;
        }
    }
    if sep.contains(';') || sep.contains('\n') {
        ";"
    } else {
        ""
    }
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
