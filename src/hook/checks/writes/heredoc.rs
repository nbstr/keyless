//! KL-HEREDOC: a credential literal written into a file through a
//! here-document.
//!
//! The port of `hooks/keyless_hooks/checks/heredoc_write.py`: the KL-WRITE act
//! spelled as a command. A body is read through [`heredocs`], the same walk
//! `strip_heredocs` blanks for every other check, and scanned with
//! [`fingerprint`]. Where the body is redirected into a file, the file's reader
//! and the evidence decide between a refusal and a note; where it feeds a
//! command's stdin, it is a note. It never rewrites: inside `<<EOF` a `${NAME}`
//! expands to an empty value before it reaches the file.

use serde_json::Value;

use super::super::detail;
use super::heredoc_text::{allowed_message, deny_message, opaque_message, stdin_message};
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::cwdwalk::cwds;
use crate::hook::event::Event;
use crate::hook::fingerprint::{self, Finding};
use crate::hook::pyos::{self, Host, Raised};
use crate::hook::secretpaths::is_allowed;
use crate::hook::shell::lookarounds::heredoc_opens;
use crate::hook::shell::text::py_strip;
use crate::hook::shell::{Heredoc, heredocs, statement_spans, words};
use crate::hook::targets::{reader_class, rewritable};
use crate::hook::verdict::Opinion;

/// The check's id, which every message opens with.
pub const CHECK: &str = "KL-HEREDOC";

/// `_REDIRECT_TOKEN.match(token)`: `1?>>?(?![&|>])`, the length of the
/// operator, for a token redirecting STDOUT.
fn redirect_len(token: &str) -> Option<usize> {
    let b = token.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'1'));
    if b.get(i) != Some(&b'>') {
        return None;
    }
    i += 1;
    // `>>?` then a lookahead: the optional second `>` is taken first, and given
    // back only when what follows it is refused, as Python backtracks.
    for len in [i + 1, i] {
        if len == i + 1 && b.get(i) != Some(&b'>') {
            continue;
        }
        if !matches!(b.get(len), Some(b'&' | b'|' | b'>')) {
            return Some(len);
        }
    }
    None
}

/// `_unquote(token)`: quotes and backslashes removed, then stripped.
fn unquote(token: &str) -> String {
    let kept: String = token.chars().filter(|c| !"'\"\\".contains(*c)).collect();
    py_strip(&kept).to_owned()
}

/// `_destination(opener)`: the file the heredoc's own line redirects into, or
/// "".
fn destination(opener: &str) -> String {
    let mut view = opener.to_owned();
    for open in heredoc_opens(opener) {
        // Every byte of an opener is ASCII, so blanking it keeps every offset.
        if view.is_char_boundary(open.start) && view.is_char_boundary(open.end) {
            view.replace_range(open.start..open.end, &" ".repeat(open.end - open.start));
        }
    }
    let spans = words(&view);
    for (index, &(start, end)) in spans.iter().enumerate() {
        let token = view.get(start..end).unwrap_or_default();
        let Some(n) = redirect_len(token) else {
            continue;
        };
        let glued = token.get(n..).unwrap_or_default();
        if !glued.is_empty() {
            return unquote(glued);
        }
        return spans
            .get(index + 1)
            .map(|&(a, b)| unquote(view.get(a..b).unwrap_or_default()))
            .unwrap_or_default();
    }
    String::new()
}

/// `start_of(payload)`: the call's cwd when it is absolute, else the
/// process's.
fn start_of(call: &Call, host: &Host) -> Result<Vec<String>, Raised> {
    if !call.cwd.is_empty() && pyos::isabs(&call.cwd) {
        return Ok(vec![call.cwd.clone()]);
    }
    Ok(vec![host.getcwd()?.to_owned()])
}

/// `Walk(cmd, start)`, built on first use, and its `at`.
struct Walk {
    start: Vec<String>,
    starts: Vec<usize>,
    cwds: Vec<Vec<String>>,
}

impl Walk {
    fn new(cmd: &str, start: Vec<String>, host: &Host) -> Result<Self, Raised> {
        let starts = statement_spans(cmd).iter().map(|&(a, _)| a).collect();
        let cwds = cwds(cmd, &start, host)?;
        Ok(Walk {
            start,
            starts,
            cwds,
        })
    }

    /// The directories at `offset`: the last statement starting at or before
    /// it, or the starting ones ahead of the first. `None` is Python's `-1`.
    fn at(&self, offset: Option<usize>) -> &[String] {
        let index = offset.and_then(|o| self.starts.partition_point(|&s| s <= o).checked_sub(1));
        index
            .and_then(|k| self.cwds.get(k))
            .map_or(self.start.as_slice(), Vec::as_slice)
    }
}

/// KL-HEREDOC's verdict on one call.
///
/// # Errors
///
/// Where the Python check raises: the working directory gone, or a ported
/// path function on its own terms.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.kind != ToolKind::Shell {
        return Ok(None);
    }
    let cmd = call.command.as_str();
    if cmd.is_empty() || !cmd.contains("<<") {
        return Ok(None);
    }
    let host = Host::from_process();
    let mut worst = None;
    let mut walk: Option<Walk> = None;
    for doc in heredocs(cmd) {
        if py_strip(&doc.body).is_empty() {
            continue;
        }
        let findings = fingerprint::scan(&doc.body, 8);
        if findings.is_empty() {
            continue;
        }
        if walk.is_none() {
            walk = Some(Walk::new(cmd, start_of(call, &host)?, &host)?);
        }
        let Some(walk) = walk.as_ref() else { continue };
        let first = doc
            .spans
            .first()
            .ok_or(Raised("IndexError: list index out of range"))?;
        let dirs = walk.at(first.0.checked_sub(1));
        let verdict = judge(&doc, &findings, dirs, cfg, &host)?;
        if let Opinion::Deny { .. } = verdict {
            return Ok(Some(verdict));
        }
        if worst.is_none() {
            worst = Some(verdict);
        }
    }
    Ok(worst)
}

fn judge(
    doc: &Heredoc,
    findings: &[Finding],
    cwds: &[String],
    cfg: &Config,
    host: &Host,
) -> Result<Opinion, Raised> {
    let mut shapes: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    shapes.sort_unstable();
    shapes.dedup();
    let listed = |shapes: &[&str]| -> Value {
        Value::Array(shapes.iter().take(8).map(|s| Value::from(*s)).collect())
    };
    let target = destination(&doc.opener);
    if target.is_empty() {
        return Ok(Opinion::Warn {
            message: stdin_message(&shapes),
            detail: detail(vec![
                ("shapes", listed(&shapes)),
                ("destination", Value::from("stdin")),
            ]),
        });
    }
    let mut pairs = vec![
        ("shapes", listed(&shapes)),
        ("reader", Value::from(reader_class(&target).as_str())),
    ];
    if !rewritable(&target) && !findings.iter().any(|f| fingerprint::is_vendor(f.kind)) {
        return Ok(Opinion::Warn {
            message: opaque_message(&target, &shapes),
            detail: detail(pairs),
        });
    }
    // Allowed from EVERY directory the write may run in, each asked.
    let mut exempt = Vec::with_capacity(cwds.len());
    for cwd in cwds {
        exempt.push(is_allowed(&target, cwd, &cfg.allowed, true, host)?);
    }
    if exempt.iter().all(Option::is_some) {
        let first = exempt
            .first()
            .cloned()
            .flatten()
            .ok_or(Raised("IndexError: list index out of range"))?;
        pairs.push(("allowed_by", Value::String(first.clone())));
        return Ok(Opinion::Warn {
            message: allowed_message(&target, &shapes, &first),
            detail: detail(pairs),
        });
    }
    Ok(Opinion::Deny {
        message: deny_message(&target, &shapes),
        detail: detail(pairs),
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "heredoc_tests.rs"]
mod tests;
