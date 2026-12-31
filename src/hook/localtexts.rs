//! Every command line a Bash call has THIS machine's shell run, each with the
//! directory it runs in.
//!
//! `command_texts` answers which texts any interpreter runs. KL-FILE and KL-ENV
//! ask something narrower. A glob handed to `ssh` names nothing in this
//! directory, `env` inside a container prints the container's environment, and
//! `bash pq.sh '.*'` hands a script two characters, so a quoted word is a
//! command line here only where a LOCAL shell runs it as code.
//!
//! Three extractors, applied to each other's output:
//!
//! ```text
//! $( … ) and back-quoted spans    read on `executed_view`, so the same
//!                                 characters in single quotes, in a quoted
//!                                 here-document or behind a backslash are prose
//! bash -c '…', eval …             `local_shell_payloads`
//! bash <<EOF                      a here-document body fed to a local shell
//! ```
//!
//! Each text keeps its here-document bodies; a caller reading operands blanks
//! them. The texts at one level are disjoint pieces of the level above, but for
//! a substitution inside shell code, which both extractors find; so the work is
//! the length of the call times a constant. This is
//! `hooks/keyless_hooks/localtexts.py`.
//!
//! debt: [`DEPTH`] levels, `command_texts`' own bound.
//!       Upgrade trigger: a replayed session reads a protected file nested deeper.

use std::collections::HashSet;

use super::cwdwalk::{Dirs, Walk};
use super::pyos::{Host, Raised};
use super::scripts::{SHELLS, ShellOperand, shell_operand};
use super::shell::lookarounds::heredoc_opens;
use super::shell::text::{py_strip, sub};
use super::shell::{
    Heredoc, LOCAL_SHELLS, executed_view, head_of, heredocs, local_shell_payloads, statement_spans,
    strip_heredocs, substitution_spans,
};

/// How many levels of nesting are followed.
const DEPTH: usize = 3;

/// Where a text came from, which a refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The tool call's own command.
    Call,
    /// The body of a `$( … )` the shell runs.
    Substitution,
    /// The code handed to a local shell (`-c` or `eval`).
    ShellCode,
    /// A here-document fed to a local shell as its program.
    Fed,
}

/// One text a local shell runs, and the directories it may run in. `kind` is
/// `None` for a text `printed_texts` returns at its own top level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub kind: Option<Kind>,
    pub text: String,
    pub cwds: Dirs,
}

impl Text {
    fn new(kind: Kind, text: &str, cwds: &Dirs) -> Text {
        Text {
            kind: Some(kind),
            text: text.to_owned(),
            cwds: cwds.clone(),
        }
    }
}

/// `local_texts`: the call itself first, then everything it nests.
///
/// # Errors
///
/// Where walking a text's directories raises.
pub fn local_texts(cmd: &str, start: &Dirs, host: &Host) -> Result<Vec<Text>, Raised> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, Dirs)> = HashSet::new();
    let mut frontier = vec![Text::new(Kind::Call, cmd, start)];
    for level in 0..=DEPTH {
        let mut nested = Vec::new();
        for item in frontier {
            if py_strip(&item.text).is_empty()
                || !seen.insert((item.text.clone(), item.cwds.clone()))
            {
                continue;
            }
            if level < DEPTH {
                nested.extend(inside(&item, host)?);
            }
            out.push(item);
        }
        frontier = nested;
    }
    Ok(out)
}

/// `_inside`: the texts one level inside `item`.
fn inside(item: &Text, host: &Host) -> Result<Vec<Text>, Raised> {
    let text = item.text.as_str();
    let mut out = Vec::new();
    let mut walk: Option<Walk> = None;
    if text.contains("$(") || text.contains('`') {
        let w = Walk::new(text, &item.cwds, host)?;
        for (a, b, _) in substitution_spans(&executed_view(text)) {
            out.push(Text::new(Kind::Substitution, sub(text, a, b), w.at(a)));
        }
        walk = Some(w);
    }
    if LOCAL_SHELLS.iter().any(|shell| text.contains(shell)) {
        // A here-document's body is text, not statements of this command.
        let code = strip_heredocs(text);
        let w = match walk {
            Some(w) => w,
            None => Walk::new(text, &item.cwds, host)?,
        };
        for &(a, b) in &w.spans {
            for payload in local_shell_payloads(sub(&code, a, b), 1) {
                out.push(Text::new(Kind::ShellCode, &payload, w.at(a)));
            }
        }
        if text.contains("<<") {
            for doc in heredocs(text) {
                if let Some(&(first, _)) = doc.spans.first()
                    && feeds_a_shell(&doc)
                {
                    out.push(Text::new(
                        Kind::Fed,
                        &doc.body,
                        w.at(first.saturating_sub(1)),
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// `feeds_a_shell`: does a local shell read this here-document as its
/// PROGRAM?
///
/// `bash <<EOF` and `cat <<EOF | sh` do. `bash build.sh; cat > notes.md <<EOF`
/// has a shell on the same line and feeds it nothing, and `bash x.sh <<EOF`
/// hands a script its input.
#[must_use]
pub fn feeds_a_shell(doc: &Heredoc) -> bool {
    let line = doc.opener.as_str();
    let spans = statement_spans(line);
    for (index, &(a, b)) in spans.iter().enumerate() {
        let piece = sub(line, a, b);
        if heredoc_opens(piece)
            .first()
            .is_none_or(|m| m.tag != doc.tag)
        {
            continue;
        }
        let mut reader = piece;
        if !SHELLS.contains(&head_of(reader).as_str())
            && let Some(&(following, next_end)) = spans.get(index + 1)
        {
            if !matches!(py_strip(sub(line, b, following)), "|" | "|&") {
                return false;
            }
            reader = sub(line, following, next_end);
        }
        return SHELLS.contains(&head_of(reader).as_str())
            && shell_operand(reader) == ShellOperand::Stdin;
    }
    false
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "localtexts_tests.rs"]
mod tests;
