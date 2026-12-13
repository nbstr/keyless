//! Heads: the command a statement actually invokes, past every word that only
//! wraps it.

use super::patterns::{is_assignment, is_redirect, is_script_command_flag, is_wrapper_arg};
use super::quoting::{unquote, words};
use super::text::{from, py_strip, sub};

/// Wrapper words that TAKE a command as their argument. The head of
/// `sudo -u x env FOO=1 timeout 5 cat f` is `cat`, not `sudo`; absorbing these
/// is what stops every gate being walked past by one prefix word.
pub const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    "env",
    "nohup",
    "time",
    "timeout",
    "nice",
    "ionice",
    "stdbuf",
    "command",
    "builtin",
    "exec",
    "xargs",
    "setsid",
    "caffeinate",
    "script",
    "watch",
    "unbuffer",
];

/// Programs that run a child command given after a subcommand and a `--`:
/// `cq run [--kind k] -- <cmd>`. Unlike `env`, the bare program is a command of
/// its own (`cq status`), so it wraps only with its subcommand AND the
/// separator.
const SUBCOMMAND_RUNNERS: &[(&str, &str)] = &[("cq", "run")];

/// True when `name` TAKES a command as its argument: `env`, `sudo`, `timeout`.
pub fn is_wrapper(name: &str) -> bool {
    WRAPPERS.contains(&name)
}

/// A name and the byte offset just past the word it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub name: String,
    pub end: usize,
}

/// What the head walk found: the head, if any, and the last wrapper absorbed
/// on the way to it. A wrapper standing alone IS a command (`env` dumps the
/// environment, while `env FOO=1 cmd` runs `cmd`), and a caller that needs to
/// tell those apart cannot use the absorbed answer alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub head: Option<Head>,
    pub last_wrapper: Option<Head>,
}

/// Index of the `--` ending `<runner> <subcommand> [flags] --`.
fn runner_separator(
    stmt: &str,
    spans: &[(usize, usize)],
    index: usize,
    name: &str,
) -> Option<usize> {
    let sub_word = SUBCOMMAND_RUNNERS
        .iter()
        .find(|(runner, _)| *runner == name)
        .map(|(_, s)| *s)?;
    let &(a, b) = spans.get(index + 1)?;
    if unquote(sub(stmt, a, b)) != sub_word {
        return None;
    }
    (index + 2..spans.len()).find(|&k| spans.get(k).is_some_and(|&(a, b)| sub(stmt, a, b) == "--"))
}

/// The shared head walk. Assignment prefixes, wrapper words, wrapper flags,
/// wrapper positional arguments and redirections are absorbed; a leading path
/// and a leading backslash are stripped, so `/usr/bin/cat`, `\cat` and `cat`
/// are one name.
pub fn walk_head(stmt: &str) -> Walk {
    let mut last_wrapper: Option<Head> = None;
    let mut skip_next = false;
    let mut script_file = false;
    let mut runner_until: Option<usize> = None;
    let spans = words(stmt);
    for (index, &(start, end)) in spans.iter().enumerate() {
        let tok = sub(stmt, start, end);
        if tok.is_empty() {
            continue;
        }
        if runner_until.is_some_and(|until| index <= until) {
            // Inside `cq run … --`: its own flags and the separator.
            continue;
        }
        if skip_next {
            // The operand of a bare redirect operator: without this the head of
            // `env > /tmp/e` is `e`, the redirect's target.
            skip_next = false;
            continue;
        }
        if is_redirect(tok) {
            if tok
                .trim_matches(|c: char| "<>&|0123456789".contains(c))
                .is_empty()
            {
                skip_next = true;
            }
            continue;
        }
        if is_assignment(tok) {
            continue;
        }
        if tok.starts_with('-') {
            // A flag belonging to a wrapper already absorbed. util-linux
            // `script -c "cmd" file` hands the command over as a string, which
            // `interpreter_payloads` scans whole.
            if last_wrapper.as_ref().is_some_and(|w| w.name == "script")
                && is_script_command_flag(tok)
            {
                skip_next = true;
            }
            continue;
        }
        if script_file {
            // `script [-q] FILE [command …]`: the first positional is the log.
            script_file = false;
            continue;
        }
        let mut name = unquote(tok).to_owned();
        // A line continuation is deleted before the shell tokenizes, so it
        // joins rather than separates: `ca\<newline>t` invokes `cat`.
        if name.contains("\\\n") {
            name = name.replace("\\\n", "");
        }
        if let Some(rest) = name.strip_prefix('\\') {
            name = rest.to_owned();
        }
        if let Some(slash) = name.rfind('/') {
            name = from(&name, slash + 1).to_owned();
        }
        if name.is_empty() {
            continue;
        }
        if last_wrapper.is_some() && is_wrapper_arg(&name) {
            continue;
        }
        if is_wrapper(&name) {
            script_file = name == "script";
            last_wrapper = Some(Head { name, end });
            continue;
        }
        if let Some(separator) = runner_separator(stmt, &spans, index, &name) {
            runner_until = Some(separator);
            let end = spans.get(separator).map_or(end, |&(_, b)| b);
            last_wrapper = Some(Head { name, end });
            continue;
        }
        return Walk {
            head: Some(Head { name, end }),
            last_wrapper,
        };
    }
    Walk {
        head: None,
        last_wrapper,
    }
}

/// The command name a statement actually invokes, or "" when undecidable.
///
/// "" means "I could not tell", never "it is safe": every caller treats it as
/// no opinion about the head and falls back to the operand evidence.
pub fn head_of(stmt: &str) -> String {
    if py_strip(stmt).is_empty() {
        return String::new();
    }
    walk_head(stmt).head.map(|h| h.name).unwrap_or_default()
}

/// The head, where a lone wrapper counts as the command.
///
/// For a check whose subject IS a wrapper word (`env` printing the
/// environment) the absorbed head is the wrong answer, and so is the raw first
/// token, because `sudo env printenv` runs `printenv`. This absorbs everything
/// and falls back to the last wrapper only when nothing followed it.
pub fn head_or_wrapper(stmt: &str) -> Option<Head> {
    if py_strip(stmt).is_empty() {
        return None;
    }
    let walk = walk_head(stmt);
    walk.head.or(walk.last_wrapper)
}

/// The statement text following its head word, wrappers and assignments gone,
/// flags and quotes kept.
pub fn rest_after_head(stmt: &str) -> &str {
    match walk_head(stmt).head {
        Some(head) => py_strip(from(stmt, head.end)),
        None => "",
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "head_tests.rs"]
mod tests;
