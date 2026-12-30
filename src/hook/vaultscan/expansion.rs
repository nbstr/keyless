//! A call's own literal variables, substituted in place: `F=.env; cat $F` is
//! the same act as `cat .env`.
//!
//! This is `shellview.expansion` (nbstr/keyless#172), which the vault scan
//! reads in place of the grammar's `expand_local_assignments`: one pass of
//! substitution per statement, every separator kept, and a budget on how much
//! the text may grow. The grammar's version substitutes each reference over the
//! whole text in turn, so a value that names its own variable
//! (`F='$F$F'; cat $F`) grows past any bound inside one call, and a hook that
//! never answers lets the call through.
//!
//! debt: a copy of the grammar function the shell lane is porting into
//!       `src/hook/shell/` under #172. Upgrade trigger: that port lands; the
//!       scan then calls it and this file goes.

use std::cell::Cell;
use std::collections::HashMap;

use crate::hook::shell::lookarounds::replace_var_refs;
use crate::hook::shell::patterns::simple_assign;
use crate::hook::shell::text::{from, sub};
use crate::hook::shell::{statement_spans, unquote, words};

/// How many characters substitution may add to one text.
const MAX_GROWTH: i64 = 1 << 16;

/// Python's `len` of a `str`.
fn chars(text: &str) -> i64 {
    i64::try_from(text.chars().count()).unwrap_or(i64::MAX)
}

/// `expansion`: `cmd` with its literal variables substituted in place, or
/// `None` when it grew past [`MAX_GROWTH`], which the caller reads as a text
/// it could not finish reading.
pub fn expansion(cmd: &str) -> Option<String> {
    if cmd.is_empty() || !cmd.contains('$') {
        return Some(cmd.to_owned());
    }
    let out = expanded(cmd);
    (chars(&out) <= chars(cmd).saturating_add(MAX_GROWTH)).then_some(out)
}

/// `_expanded`, joined: each statement with the names bound before it
/// substituted, once, while the growth budget lasts.
fn expanded(cmd: &str) -> String {
    let mut env: HashMap<String, String> = HashMap::new();
    let room = Cell::new(MAX_GROWTH);
    let mut out = String::with_capacity(cmd.len());
    let mut past = 0usize;
    for (a, b) in statement_spans(cmd) {
        if a < past {
            // Another reading of the statement just written out.
            continue;
        }
        out.push_str(sub(cmd, past, a));
        past = b;
        let stmt = sub(cmd, a, b);
        if env.is_empty() {
            out.push_str(stmt);
        } else {
            out.push_str(&replace_var_refs(stmt, |key| {
                let found = env.get(key)?;
                if room.get() < 0 {
                    return None;
                }
                room.set(room.get() - chars(found));
                Some(found.clone())
            }));
        }
        for (start, end) in words(stmt) {
            if let Some((name, value)) = simple_assign(sub(stmt, start, end)) {
                env.insert(name.to_owned(), unquote(value).to_owned());
            }
        }
    }
    out.push_str(from(cmd, past));
    out
}
