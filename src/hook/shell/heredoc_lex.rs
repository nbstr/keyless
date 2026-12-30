//! Here-documents: where each one opens, and which lines are its body.
//!
//! A body is text no check reads as a command (that is the whole reason
//! [`super::heredoc::strip_heredocs`] blanks it), so this walk decides what
//! every gate is allowed to SEE. Recognising an opener the shell does not is
//! therefore a hole, not a false positive: the lines after it vanish from every
//! check at once. That is why this is a lexer over quotes, comments, escapes,
//! arithmetic and substitution contexts rather than a pattern over lines.
//!
//! The Python pack's `heredoc_lex`, ported as written: it walks code points, as
//! Python does, and answers in byte offsets.

use super::arithmetic::arithmetic_end;
use super::heredoc::Heredoc;
use super::heredoc_context::{Kind, Lexer};
use super::heredoc_word::{at, ends_body, find, line_at, opener_word, skip_bracketed};
use super::lookarounds::heredoc_open_at;
use super::text::Chars;

/// A here-document under construction: its body lines as code-point spans.
struct Doc {
    start: usize,
    nested: bool,
    tag: String,
    quoted: bool,
    opener: String,
    spans: Vec<(usize, usize)>,
    kept: bool,
}

/// A here-document whose body has not started: the doc, the context stack it
/// was opened in, and the quote enclosing it, if any.
struct Pending {
    doc: usize,
    frames: Vec<u64>,
    quote: Option<Kind>,
}

/// Step past arithmetic, or into a `$(`, a backtick or a subshell paren.
fn open_substitution(cmd: &str, t: &Chars<'_>, i: usize, lex: &mut Lexer) -> usize {
    if at(t, i, "$((") || at(t, i, "((") {
        let end = arithmetic_end(cmd, t.byte(i));
        if end > 0 {
            return t.index(end);
        }
    }
    if t.is(i, '`') {
        lex.push(Kind::Backtick);
        return i + 1;
    }
    if at(t, i, "$(") {
        lex.push(Kind::Dollar);
        return i + 2;
    }
    lex.push(Kind::Paren);
    i + 1
}

/// The walk's state: the command, the docs found, the docs whose bodies are
/// still to come, and the context stack.
struct Walk<'a> {
    cmd: &'a str,
    t: Chars<'a>,
    found: Vec<Doc>,
    pending: Vec<Pending>,
    lex: Lexer,
}

impl Walk<'_> {
    fn open(&mut self, i: usize, tag: String, quoted: bool, quote: Option<Kind>) {
        let start = self.t.byte(i);
        let opener = line_at(&self.t, i);
        self.pending.push(Pending {
            doc: self.found.len(),
            frames: self.lex.frames(),
            quote,
        });
        self.found.push(Doc {
            tag,
            quoted,
            opener,
            spans: Vec::new(),
            kept: true,
            start,
            nested: quote.is_some(),
        });
    }

    /// An opener inside a quoted string: the script of `bash -c '…'`.
    fn quoted_opener(&mut self, i: usize) -> usize {
        let quote = self.lex.top();
        let Some(m) = heredoc_open_at(self.cmd, self.t.byte(i)) else {
            return i + 2;
        };
        if m.quote.is_some() && m.quote == quote.map(Kind::closer) {
            return i + 2;
        }
        self.open(i, m.tag.to_owned(), m.quote.is_some(), quote);
        self.t.index(m.end)
    }

    /// At the start of a line after an opener: read the pending bodies, or
    /// keep waiting. Returns the offset to resume lexing at.
    ///
    /// A doc whose context CLOSED before the line ended has no body at all
    /// (bash and zsh both run the line after `$(cat <<EOF)` as a command), so
    /// it is dropped. A doc opened outside any quote waits while the line ended
    /// inside one, because the shell reads bodies after the newline that ENDS
    /// the command. A doc opened inside a quote needs that same quote still
    /// open and innermost.
    fn read_bodies(&mut self, mut i: usize) -> usize {
        let pending = std::mem::take(&mut self.pending);
        let mut alive = Vec::new();
        for entry in pending {
            if self.lex.holds(&entry.frames) {
                alive.push(entry);
            } else if let Some(doc) = self.found.get_mut(entry.doc) {
                doc.kept = false;
            }
        }
        if alive.is_empty() {
            return i;
        }
        for entry in &alive {
            let waits = match entry.quote {
                Some(_) => !self.lex.is(&entry.frames),
                None => self.lex.top().is_some_and(Kind::is_quote),
            };
            if waits {
                self.pending = alive;
                return i;
            }
        }
        let n = self.t.len();
        for entry in &alive {
            let Some(tag) = self.found.get(entry.doc).map(|d| d.tag.clone()) else {
                continue;
            };
            while i < n {
                let nl = find(&self.t, '\n', i);
                let line_end = nl.unwrap_or(n);
                let line = self.t.slice(i, line_end);
                if entry.quote.is_some_and(|q| line.contains(q.closer())) {
                    // A line that may close the enclosing string ends the body,
                    // and lexing resumes ON it so the quote is seen closing.
                    return i;
                }
                let line_start = i;
                i = nl.map_or(n, |nl| nl + 1);
                if ends_body(line, &tag) {
                    break;
                }
                if let Some(doc) = self.found.get_mut(entry.doc) {
                    doc.spans.push((line_start, line_end));
                }
            }
        }
        i
    }
}

/// Every here-document in the command, in the order they open.
///
/// ONE walk, shared with [`super::heredoc::strip_heredocs`]: the bodies a
/// check may read and the bodies every other check must not read are the same
/// set, or a body becomes visible to an act-detection trigger by accident.
///
/// An UNTERMINATED heredoc is reported with the body it accumulated: the tool
/// call carries the text whether or not the delimiter arrived.
///
/// Each rule in the walk is a spelling that hid the line after it:
///
/// ```text
/// cat <<<"EOF"      a here-STRING; its word is inline and opens nothing
/// echo '<<EOF'      quoted text
/// true # <<EOF      a comment
/// echo $((1<<x))    an arithmetic shift, and `$[1<<x]` too
/// cat \<<EOF        an escaped `<`: a plain `<EOF` redirect
/// $(cat <<EOF)      a substitution that closed before its line ended:
/// `cat <<EOF`       bash and zsh both read the next line as a COMMAND
/// ```
///
/// Two more decide where a body starts and ends. A line continuation moves the
/// body below the LOGICAL line, which may hold a command of its own; and the
/// delimiter is the whole shell word with its quotes removed: `<<EOF-X` ends
/// at `EOF-X`, never at `EOF`.
///
/// An opener inside a quoted string (the script of `bash -c '…'` or `ssh host
/// "…"`) is recognised while its quote is still open when the line ends, and
/// its body stops at the first line that could close that quote.
pub fn heredocs(cmd: &str) -> Vec<Heredoc> {
    if !cmd.contains("<<") {
        return Vec::new();
    }
    let mut w = Walk {
        cmd,
        t: Chars::new(cmd),
        found: Vec::new(),
        pending: Vec::new(),
        lex: Lexer::default(),
    };
    let n = w.t.len();
    let mut i = 0;
    while i < n {
        let t = &w.t;
        let top = w.lex.top();
        if t.is(i, '\n') {
            i += 1;
            if !w.pending.is_empty() {
                i = w.read_bodies(i);
            }
            continue;
        }
        if top == Some(Kind::Single) {
            if t.is(i, '\'') {
                w.lex.pop();
            } else if at(t, i, "<<") {
                i = w.quoted_opener(i);
                continue;
            }
            i += 1;
            continue;
        }
        if t.is(i, '\\') {
            // An escape in every context but '…'. A backslash-newline joins the
            // line to the next, so no body can start at that newline. Inside
            // backticks an escaped backtick is a nested substitution's own.
            if t.is(i + 1, '`') && w.lex.has(Kind::Backtick) {
                if top == Some(Kind::EscBacktick) {
                    w.lex.pop();
                } else if !w.lex.has(Kind::EscBacktick) {
                    w.lex.push(Kind::EscBacktick);
                }
            }
            i += 2;
            continue;
        }
        if top == Some(Kind::AnsiC) {
            // ANSI-C quoting, where a backslash DOES escape: `$'\''` is one
            // quote character and the string is already closed.
            if t.is(i, '\'') {
                w.lex.pop();
            } else if at(t, i, "<<") {
                i = w.quoted_opener(i);
                continue;
            }
            i += 1;
            continue;
        }
        if top == Some(Kind::Double) {
            if t.is(i, '"') {
                w.lex.pop();
                i += 1;
                continue;
            }
            if t.is(i, '`') || at(t, i, "$(") {
                i = open_substitution(cmd, t, i, &mut w.lex);
                continue;
            }
            if at(t, i, "<<") {
                i = w.quoted_opener(i);
                continue;
            }
            i += 1;
            continue;
        }
        // A command context: the top level, `$( … )`, `( … )` or a backtick.
        if at(t, i, "$'") {
            w.lex.push(Kind::AnsiC);
            i += 2;
            continue;
        }
        if t.is(i, '\'') {
            w.lex.push(Kind::Single);
            i += 1;
            continue;
        }
        if t.is(i, '"') {
            w.lex.push(Kind::Double);
            i += 1;
            continue;
        }
        if t.is(i, '`') && top == Some(Kind::Backtick) {
            w.lex.pop();
            i += 1;
            continue;
        }
        if t.is(i, '#') && (i == 0 || t.is_in(i - 1, " \t\n;&|()")) {
            i = find(t, '\n', i).unwrap_or(n);
            continue;
        }
        if t.is(i, '`') || at(t, i, "$(") || at(t, i, "((") {
            i = open_substitution(cmd, t, i, &mut w.lex);
            continue;
        }
        if at(t, i, "$[") || at(t, i, "${") {
            i = skip_bracketed(t, i + 1);
            continue;
        }
        if t.is(i, '(') {
            w.lex.push(Kind::Paren);
            i += 1;
            continue;
        }
        if t.is(i, ')') {
            if matches!(top, Some(Kind::Dollar | Kind::Paren)) {
                w.lex.pop();
            }
            i += 1;
            continue;
        }
        if at(t, i, "<<") {
            // `<<<` opens nothing: `<` ends a delimiter word, so its tag is
            // empty and the walk steps on; a here-string's word is inline.
            match opener_word(t, i, w.lex.has(Kind::Backtick)) {
                None => i += 2,
                Some((tag, quoted, end)) => {
                    w.open(i, tag, quoted, None);
                    i = end;
                }
            }
            continue;
        }
        i += 1;
    }
    let t = &w.t;
    w.found
        .into_iter()
        .filter(|doc| doc.kept)
        .map(|doc| Heredoc {
            body: doc
                .spans
                .iter()
                .map(|&(a, b)| t.slice(a, b))
                .collect::<Vec<_>>()
                .join("\n"),
            spans: doc
                .spans
                .iter()
                .map(|&(a, b)| (t.byte(a), t.byte(b)))
                .collect(),
            tag: doc.tag,
            quoted: doc.quoted,
            opener: doc.opener,
            start: Some(doc.start),
            nested: doc.nested,
        })
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "heredoc_lex_tests.rs"]
mod tests;
