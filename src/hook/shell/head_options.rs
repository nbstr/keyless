//! A wrapper's options, as the head walk reads them: a `--long` option and a
//! `-abc` cluster, each by the wrapper's grammar, forking a second reading
//! wherever the grammar cannot decide.

use super::head_walk::{CommandString, Pending, State, Walker};
use super::patterns::py_isdigit;
use super::text::from;
use super::wrappers::{Grammar, Kind};

impl Walker<'_> {
    /// What the next word is after a `--long` option (`long` without its
    /// dashes). `here` is the reading's state after the option.
    pub(super) fn long_option(
        &mut self,
        gram: &Grammar,
        long: &str,
        start: usize,
        end: usize,
        here: State,
    ) -> Option<Pending> {
        let (name, attached) = match long.split_once('=') {
            Some((name, _)) => (name, true),
            None => (long, false),
        };
        let kind = gram.long_kind(name);
        if attached {
            // `--opt=value` carries its own value, known option or not.
            if kind == Kind::Str {
                self.out.strings.push(CommandString {
                    start: start + 2 + name.len() + 1,
                    end,
                    joined: false,
                });
            }
            return None;
        }
        match kind {
            Kind::Value => Some(Pending::Value),
            Kind::Str => Some(Pending::Str),
            Kind::Unknown | Kind::Ambiguous => {
                self.fork(State {
                    pend: Some(Pending::Value),
                    ..here
                });
                None
            }
            Kind::Flag | Kind::Optional => None,
        }
    }

    /// What the next word is after a `-abc` cluster, and the positionals left,
    /// forking at each letter the grammar cannot decide.
    pub(super) fn short_option(
        &mut self,
        gram: &Grammar,
        tok: &str,
        start: usize,
        end: usize,
        here: State,
    ) -> (Option<Pending>, usize) {
        let mut pos = here.pos;
        let body = from(tok, 1);
        if gram.numeric_option && !body.is_empty() && body.chars().all(py_isdigit) {
            // `nice -5 cmd`, the historical spelling of `-n 5`.
            return (None, pos);
        }
        for (at, letter) in body.char_indices() {
            let kind = gram.short_kind(letter);
            if gram.drops_positional.contains(letter) {
                pos = 0;
            }
            let rest_at = at + letter.len_utf8();
            let rest = from(body, rest_at);
            match kind {
                Kind::Flag => continue,
                // A value only when attached, and the rest of the cluster is it.
                Kind::Optional => return (None, pos),
                Kind::Value | Kind::Str => {
                    if rest.is_empty() {
                        let next = if kind == Kind::Str {
                            Pending::Str
                        } else {
                            Pending::Value
                        };
                        return (Some(next), pos);
                    }
                    if kind == Kind::Str {
                        self.out.strings.push(CommandString {
                            start: start + 1 + rest_at,
                            end,
                            joined: false,
                        });
                    }
                    return (None, pos);
                }
                Kind::Unknown | Kind::Ambiguous => {
                    // Also read it as taking a value: the rest of the cluster
                    // when there is one, the next word when there is not.
                    self.fork(State {
                        pos,
                        pend: if rest.is_empty() {
                            Some(Pending::Value)
                        } else {
                            None
                        },
                        last: here.last.clone(),
                        ..here
                    });
                }
            }
        }
        (None, pos)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "head_options_tests.rs"]
mod tests;
