//! Here-documents: finding their bodies, and blanking them.

use std::collections::VecDeque;

use super::lookarounds::heredoc_opens;
use super::quoting::strip_quoted;
use super::text::{Chars, py_strip};

/// One here-document: its delimiter, how it was opened, and its body.
///
/// `opener` is the whole LINE that opened it, unblanked, so a caller can ask
/// what the heredoc is fed to and where its output goes. `quoted` records
/// whether the delimiter was quoted, which decides whether the shell expands
/// the body before it lands. `spans` are the byte spans of the body's lines in
/// the command, newlines excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heredoc {
    pub tag: String,
    pub quoted: bool,
    pub opener: String,
    pub body: String,
    pub spans: Vec<(usize, usize)>,
}

/// Every here-document in the command, in the order they open.
///
/// ONE walk, shared with [`strip_heredocs`]: the bodies a check may read and
/// the bodies every other check must not read are the same set, or a body
/// becomes visible to an act-detection trigger by accident.
///
/// An UNTERMINATED heredoc is reported with the body it accumulated: the tool
/// call carries the text whether or not the delimiter arrived.
pub fn heredocs(cmd: &str) -> Vec<Heredoc> {
    if !cmd.contains("<<") {
        return Vec::new();
    }
    let mut found: Vec<Heredoc> = Vec::new();
    let mut lines: Vec<Vec<&str>> = Vec::new();
    // Indices into `found`, in the order the shell will read the bodies.
    let mut pending: VecDeque<usize> = VecDeque::new();
    let mut pos = 0;
    for line in cmd.split('\n') {
        let line_start = pos;
        pos += line.len() + 1;
        if let Some(&current) = pending.front() {
            let closes = found
                .get(current)
                .is_some_and(|doc| py_strip(line) == doc.tag);
            if closes {
                pending.pop_front();
            } else if let (Some(doc), Some(body)) = (found.get_mut(current), lines.get_mut(current))
            {
                let end = (line_start + line.len()).min(cmd.len());
                doc.spans.push((line_start, end));
                body.push(line);
            }
            continue;
        }
        for (tag, quoted) in heredoc_opens(line) {
            pending.push_back(found.len());
            found.push(Heredoc {
                tag,
                quoted,
                opener: line.to_owned(),
                body: String::new(),
                spans: Vec::new(),
            });
            lines.push(Vec::new());
        }
    }
    for (doc, body) in found.iter_mut().zip(lines) {
        doc.body = body.join("\n");
    }
    found
}

/// Blank here-document bodies, preserving byte length.
///
/// A runbook, a README or a generated script written through a heredoc is text
/// ABOUT commands; a check that reads the raw command fires on the prose inside
/// the body instead of on the command that carries it. The blanking is about
/// ACT detection. A body redirected into a file IS that file's content, and a
/// check that needs it reads it through [`heredocs`], which walks the same
/// spans this blanks.
pub fn strip_heredocs(cmd: &str) -> String {
    if !cmd.contains("<<") {
        return cmd.to_owned();
    }
    let t = Chars::new(cmd);
    let mut blank = vec![false; t.len()];
    for doc in heredocs(cmd) {
        for (start, end) in doc.spans {
            for k in t.index(start)..t.index(end) {
                if let Some(b) = blank.get_mut(k) {
                    *b = true;
                }
            }
        }
    }
    t.render(&blank)
}

/// The both-stripped view: heredoc bodies blanked, then quotes blanked.
pub fn stripped(cmd: &str) -> String {
    strip_quoted(&strip_heredocs(cmd))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "heredoc_tests.rs"]
mod tests;
