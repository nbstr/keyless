//! The head walk: every reading of a statement's head.
//!
//! The walk is the Python pack's `_head_walk`: each wrapper's options are read
//! by its grammar ([`super::wrappers`]), and wherever the grammar cannot decide
//! (an option it does not know, one that takes a value in one variant and none
//! in another, a positional that is not shaped like one) the OTHER reading is
//! walked too. `sudo --frobnicate x <verb>` yields both `x` and `<verb>` as
//! candidate heads, and every check judges both. That is the fail-closed
//! direction: a wrong extra candidate costs a refusal on a spelling nobody
//! types, a missing one is a bypass.

use std::collections::{BTreeSet, HashSet};

use super::assignment::assignment_split;
use super::head::Head;
use super::patterns::{is_assignment, is_redirect, is_wrapper_arg};
use super::quoting::{unquote, words};
use super::text::{from, sub};
use super::wrappers::GRAMMAR;

/// Programs that run a child command given after a subcommand and a `--`:
/// `cq run [--kind k] -- <cmd>`. Unlike `env`, the bare program is a command of
/// its own (`cq status`), so it wraps only with its subcommand AND the
/// separator.
const SUBCOMMAND_RUNNERS: &[(&str, &str)] = &[("cq", "run")];

/// A command word: its name and its byte span in the statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

/// One way the shell can read a statement's head: the command word, or `None`
/// when nothing follows the wrappers; the last wrapper word, which IS the
/// command when it stands alone; and the byte offset of the first wrapper
/// word. Python's `Reading`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub head: Option<Word>,
    pub last_wrapper: Option<Head>,
    pub wrapped_at: Option<usize>,
}

/// A command-string option's value: its byte span, and whether its words are
/// JOINED into one command line (`watch`) rather than unquoted as one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandString {
    pub start: usize,
    pub end: usize,
    pub joined: bool,
}

/// Everything one head walk learns, across all of its readings: the readings,
/// primary first; the byte offsets of the words consumed as an option's value
/// or a wrapper's positional, which are never the command; and the
/// command-string option values, in the order the walk met them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeadWalk {
    pub spans: Vec<(usize, usize)>,
    pub readings: Vec<Reading>,
    pub values: BTreeSet<usize>,
    pub strings: Vec<CommandString>,
}

/// What the next word is to a reading: an option's value, a command-string
/// option's value, or a bare redirect's operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Pending {
    Value,
    Str,
    Redirect,
}

/// The state of one reading: the next word, the wrapper whose options are
/// being read (an index into [`GRAMMAR`]), whether its options are still open,
/// how many of its positionals are left, what the next word is, the last
/// wrapper, the first wrapper's offset, and the end of a runner's own words.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct State {
    pub(super) i: usize,
    pub(super) g: Option<usize>,
    pub(super) opts: bool,
    pub(super) pos: usize,
    pub(super) pend: Option<Pending>,
    pub(super) last: Option<Head>,
    pub(super) wrapped_at: Option<usize>,
    pub(super) runner_until: Option<usize>,
}

const START: State = State {
    i: 0,
    g: None,
    opts: false,
    pos: 0,
    pend: None,
    last: None,
    wrapped_at: None,
    runner_until: None,
};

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

/// The command name a word invokes: quotes, line continuations, a leading
/// backslash and a leading path removed, so `/usr/bin/cat`, `\cat`, `'cat'`
/// and `ca\<newline>t` are one name.
fn command_name(tok: &str) -> String {
    let mut name = unquote(tok).to_owned();
    if name.contains("\\\n") {
        name = name.replace("\\\n", "");
    }
    if let Some(rest) = name.strip_prefix('\\') {
        name = rest.to_owned();
    }
    if let Some(slash) = name.rfind('/') {
        name = from(&name, slash + 1).to_owned();
    }
    name
}

pub(super) struct Walker<'a> {
    pub(super) stmt: &'a str,
    pub(super) spans: Vec<(usize, usize)>,
    pub(super) out: HeadWalk,
    pub(super) seen: HashSet<State>,
    pub(super) stack: Vec<State>,
}

impl Walker<'_> {
    /// Queue a reading from `state` unless it was walked already. The walk
    /// checks again when it pops a state, which alone decides the readings;
    /// this check keeps a statement of many ambiguous options from piling the
    /// stack up.
    pub(super) fn fork(&mut self, state: State) {
        if !self.seen.contains(&state) {
            self.stack.push(state);
        }
    }

    /// Run one reading from `state` to its head, forking where it must.
    fn advance(&mut self, state: State) -> Reading {
        let State {
            mut i,
            mut g,
            mut opts,
            mut pos,
            mut pend,
            mut last,
            mut wrapped_at,
            mut runner_until,
        } = state;
        while let Some(&(start, end)) = self.spans.get(i) {
            let tok = sub(self.stmt, start, end);
            let index = i;
            i += 1;
            if tok.is_empty() || runner_until.is_some_and(|until| index <= until) {
                // Inside `cq run … --`: its own flags and the separator.
                continue;
            }
            if let Some(p) = pend.take() {
                // The operand of a bare redirect operator, or an option's
                // value. Without the first, the head of `env > /tmp/e` is `e`.
                if p != Pending::Redirect {
                    self.out.values.insert(start);
                    if p == Pending::Str {
                        self.out.strings.push(CommandString {
                            start,
                            end,
                            joined: false,
                        });
                    }
                }
                continue;
            }
            if is_redirect(tok) {
                if tok
                    .trim_matches(|c: char| "<>&|0123456789".contains(c))
                    .is_empty()
                {
                    pend = Some(Pending::Redirect);
                }
                continue;
            }
            if is_assignment(tok) {
                continue;
            }
            if last.is_some() && assignment_split(tok, true).is_some() {
                // After a wrapper the word is an ARGUMENT, and `env` and `sudo`
                // parse `NAME=value` out of it after quote removal.
                continue;
            }
            let gram = g.and_then(|k| GRAMMAR.get(k));
            if tok.starts_with('-') {
                // A flag of a statement that starts with one, or a word after
                // a wrapper's options ended: no head we can name.
                let Some(gram) = gram.filter(|_| opts) else {
                    continue;
                };
                if tok == "--" {
                    opts = false;
                    continue;
                }
                if tok == "-" {
                    continue;
                }
                let here = State {
                    i,
                    g,
                    opts,
                    pos,
                    pend: None,
                    last: last.clone(),
                    wrapped_at,
                    runner_until,
                };
                (pend, pos) = match tok.strip_prefix("--") {
                    Some(long) => (self.long_option(gram, long, start, end, here), pos),
                    None => self.short_option(gram, tok, start, end, here),
                };
                continue;
            }
            if let Some(gram) = gram
                && pos > 0
            {
                // `timeout DURATION`, `chroot NEWROOT`, `flock FILE`, `su
                // LOGIN`, `script FILE`: read as the head, `script -q
                // /dev/null op read …` was a statement headed `null`.
                if !gram.fits_shape(unquote(tok)) {
                    self.fork(State {
                        i: index,
                        g,
                        opts: false,
                        pos: 0,
                        pend: None,
                        last: last.clone(),
                        wrapped_at,
                        runner_until,
                    });
                }
                self.out.values.insert(start);
                pos -= 1;
                // A wrapper reading a command string after its positional keeps
                // its options open for it: `flock FILE -c CMD`.
                opts = gram.strings_after;
                continue;
            }
            let name = command_name(tok);
            if name.is_empty() {
                continue;
            }
            if last.is_some() && is_wrapper_arg(&name) {
                continue;
            }
            if tok == "!"
                && last.as_ref().is_some_and(|w| w.name == "time")
                && wrapped_at.is_some_and(|at| from(self.stmt, at).starts_with("time"))
            {
                // `time` is a word of the shell's own grammar and `!` may follow
                // it. After any other wrapper, `env ! x`, it names a program.
                continue;
            }
            if gram.is_some_and(|gram| gram.args_are_string) {
                // `watch` joins its words and hands them to `sh -c`.
                self.out.strings.push(CommandString {
                    start,
                    end: self.stmt.len(),
                    joined: true,
                });
            }
            if let Some(k) = GRAMMAR.iter().position(|w| w.wrapper == name) {
                pos = GRAMMAR.get(k).map_or(0, |w| w.positionals);
                last = Some(Head { name, end });
                g = Some(k);
                opts = true;
                if wrapped_at.is_none() {
                    wrapped_at = Some(start);
                }
                continue;
            }
            if let Some(separator) = runner_separator(self.stmt, &self.spans, index, &name) {
                runner_until = Some(separator);
                let end = self.spans.get(separator).map_or(end, |&(_, b)| b);
                last = Some(Head { name, end });
                g = None;
                continue;
            }
            return Reading {
                head: Some(Word { name, start, end }),
                last_wrapper: last,
                wrapped_at,
            };
        }
        Reading {
            head: None,
            last_wrapper: last,
            wrapped_at,
        }
    }
}

/// Every reading of the statement's head, the primary one first, and what the
/// walk learned on the way.
///
/// The primary reading takes each option the way a single walk would: a known
/// option by its grammar, an unknown one as a flag. States are deduplicated,
/// so the readings stay linear in the statement's length however many
/// ambiguous options it carries.
pub fn head_walk(stmt: &str) -> HeadWalk {
    head_walk_at(stmt, 0, words(stmt))
}

/// [`head_walk`] for a command that starts at word `index` of `stmt`, whose
/// words are `spans`: the command an inline script runs from its own argv.
pub fn head_walk_at(stmt: &str, index: usize, spans: Vec<(usize, usize)>) -> HeadWalk {
    let mut w = Walker {
        stmt,
        spans,
        out: HeadWalk::default(),
        seen: HashSet::new(),
        stack: vec![State { i: index, ..START }],
    };
    while let Some(state) = w.stack.pop() {
        if w.seen.contains(&state) {
            continue;
        }
        w.seen.insert(state.clone());
        let reading = w.advance(state);
        w.out.readings.push(reading);
    }
    w.out.spans = w.spans;
    w.out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "head_walk_tests.rs"]
mod tests;
