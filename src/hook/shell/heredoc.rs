//! Here-documents: finding their bodies, and blanking them.

pub use super::heredoc_lex::heredocs;
use super::quoting::strip_quoted;
use super::text::Chars;

/// One here-document: its delimiter, how it was opened, and its body.
///
/// `opener` is the whole LINE that opened it, unblanked, so a caller can ask
/// what the heredoc is fed to and where its output goes. `quoted` records
/// whether the delimiter was quoted, which decides whether the shell expands
/// the body before it lands. `spans` are the byte spans of the body's lines in
/// the command, newlines excluded. `start` is the byte offset of its `<<`, and
/// `nested` is true when that operator sits inside a quoted string, the script
/// of `bash -c '…'`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heredoc {
    pub tag: String,
    pub quoted: bool,
    pub opener: String,
    pub body: String,
    pub spans: Vec<(usize, usize)>,
    pub start: Option<usize>,
    pub nested: bool,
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
