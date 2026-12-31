//! Statements: where a shell begins reading a new command.

use super::arithmetic::arithmetic_end;
use std::collections::HashSet;

use super::argv_exec::command_starts;
use super::delegation::delegated_spans;
use super::head_walk::{Reading, head_walk, head_walk_at};
use super::heredoc::{strip_heredocs, stripped};
use super::languages::is_foreign;
use super::lookarounds::keyword_cuts;
use super::patterns::is_wrapper_arg;
use super::text::{Chars, py_strip, sub};

/// One flag per byte of `text`: inside arithmetic, delimiters included. None of
/// those bytes can begin a command.
///
/// A command substitution NESTED in the arithmetic is masked too, and that is
/// safe: `substitution_spans` returns it as a command line of its own, so
/// `$(( $(pass show x) + 1 ))` is still read as the vault read it is.
fn arithmetic_mask(text: &str) -> Vec<bool> {
    let mut masked = vec![false; text.len()];
    let mut i = 0;
    while i < text.len() {
        let end = arithmetic_end(text, i);
        if end > 0 {
            for m in masked.iter_mut().take(end).skip(i) {
                *m = true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    masked
}

/// Byte offsets where a shell would begin reading a new COMMAND, over a
/// stripped view, sorted and distinct.
///
/// Offset 0 is included only for a string that is not all whitespace: an empty
/// command has no command positions at all, which is different from having one
/// at 0.
pub fn separator_positions(view: &str) -> Vec<usize> {
    if py_strip(view).is_empty() {
        return Vec::new();
    }
    let t = Chars::new(view);
    let n = t.len();
    let mut pos = vec![0usize];
    // Arithmetic words are variables and operators, never commands: cut at the
    // `(` of `$((pass + 1))` and it became a statement headed `pass`.
    let masked = arithmetic_mask(view);
    let mut i = 0;
    while i < n {
        if masked.get(t.byte(i)).copied().unwrap_or(false) {
            i += 1;
            continue;
        }
        // `{` opens a group only when a space follows, and `}` closes one only
        // when a space or `;` precedes. Without that `cat ${F}` is cut into
        // `cat $` and `F}`, which destroys the operand this module reads.
        if t.is(i, '{') && !(i + 1 < n && t.is_space(i + 1)) {
            i += 1;
            continue;
        }
        if t.is(i, '}') && !(i > 0 && (t.is_space(i - 1) || t.is(i - 1, ';'))) {
            i += 1;
            continue;
        }
        if t.is(i, '|') && i > 0 && t.is(i - 1, '>') {
            // `>|` is one redirect, and what follows it is a file.
            i += 1;
            continue;
        }
        if t.is_in(i, ";\n&|(){}") {
            let mut j = i + 1;
            // Absorb a two-character operator so the position lands past it.
            if j < n && t.is_in(j, "&|") {
                j += 1;
            }
            pos.push(t.byte(j));
            i = j;
            continue;
        }
        i += 1;
    }
    // After a shell keyword, a command begins.
    pos.extend(keyword_cuts(view));
    pos.retain(|&p| p <= view.len());
    pos.sort_unstable();
    pos.dedup();
    pos
}

/// The code-point index past a `!` that negates the command starting at
/// `start`, or `start` when there is none. The caller asks again, so `! ! cmd`
/// is `cmd`.
///
/// `! cmd` runs `cmd` and turns its exit code round, so the statement is `cmd`,
/// and every reader of its first word is right without knowing `!` exists. Only
/// a `!` that is a word of its own where a statement begins is the negation:
/// `!foo` is a history reference and `!(x)` a glob. `[[ a && ! -f F ]]` is cut
/// at its `&&`, and its `!` negates a test; no command starts with a dash, which
/// tells the two apart.
fn past_negation(t: &Chars<'_>, start: usize, end: usize) -> usize {
    let mut at = start + 1;
    if !t.is(start, '!') || (at < end && !t.is_space(at)) {
        return start;
    }
    while at < end && t.is_space(at) {
        at += 1;
    }
    if at < end && t.is(at, '-') { start } else { at }
}

/// Byte spans of each statement in the RAW command.
pub fn statement_spans(cmd: &str) -> Vec<(usize, usize)> {
    if cmd.is_empty() {
        return Vec::new();
    }
    let view = stripped(cmd);
    let t = Chars::new(&view);
    let cuts = separator_positions(&view);
    let mut spans = Vec::new();
    for (idx, &cut) in cuts.iter().enumerate() {
        let mut start = t.index(cut);
        let mut end = cuts.get(idx + 1).map_or(t.len(), |&next| t.index(next));
        // Trim the separators themselves off the front, and an arithmetic
        // command, `(( pass += 1 ))`, whose words run nothing.
        while start < end {
            let arith_end = arithmetic_end(&view, t.byte(start));
            if arith_end > 0 {
                start = t.index(arith_end);
                continue;
            }
            if t.is_in(start, ";&|(){}\n") || t.is_space(start) {
                start += 1;
                continue;
            }
            let past = past_negation(&t, start, end);
            if past == start {
                break;
            }
            start = past;
        }
        // And off the back, but only a closer with no opener of its own inside
        // the slice, so `$(env)` yields `env` while `cat ${F}` keeps its brace.
        while end > start {
            let Some(last) = t.at(end - 1) else { break };
            if super::text::py_space(last) || ";&|\n".contains(last) {
                end -= 1;
                continue;
            }
            if last == ')' || last == '}' {
                let opener = if last == ')' { '(' } else { '{' };
                let slice = t.slice(start, end);
                if slice.matches(last).count() > slice.matches(opener).count() {
                    end -= 1;
                    continue;
                }
            }
            break;
        }
        if start < end && !py_strip(sub(cmd, t.byte(start), t.byte(end))).is_empty() {
            let (a, b) = (t.byte(start), t.byte(end));
            spans.push((a, b));
            spans.extend(alternate_spans(cmd, a, b));
        }
    }
    spans
}

/// The other readings of one statement's head, as statements of their own.
///
/// `sudo --frobnicate x op read …` is headed `x` on its primary reading and
/// `op` on the reading where the unknown option took `x` as its value. The
/// second becomes the statement `op read …`, a suffix of the first, so every
/// check that walks statements judges it with no check having to know
/// readings exist.
///
/// So does `perl -e 'exec @ARGV' op read …`: the script runs the words after
/// it, and they are the statement `op read …` ([`super::argv_exec`]). That
/// command is read by the same rules again, however many such scripts are
/// stacked. One in the middle of a stack ends where its command begins,
/// because the command is a statement already: spelling the rest of the line
/// once per level would make every check quadratic in the depth.
///
/// And so does the command after `find`'s `-exec`, `-execdir`, `-ok` or
/// `-okdir` ([`delegated_spans`]), with its own readings.
fn alternate_spans(cmd: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut out = readings_spans(cmd, start, end);
    for (a, b) in delegated_spans(cmd, start, end) {
        out.push((a, b));
        out.extend(readings_spans(cmd, a, b));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The head readings and argv commands of one statement, [`alternate_spans`]'
/// first two kinds.
fn readings_spans(cmd: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let text = strip_heredocs(sub(cmd, start, end));
    let walk = head_walk(&text);
    let runners = text.contains("argv") || text.contains("ARGV");
    let toks: Vec<&str> = if runners {
        walk.spans.iter().map(|&(a, b)| sub(&text, a, b)).collect()
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut pending = vec![walk];
    while let Some(walk) = pending.pop() {
        let primary = walk
            .readings
            .first()
            .and_then(|r| r.head.as_ref())
            .map(|h| h.start);
        for r in &walk.readings {
            if let Some(head) = &r.head
                && Some(head.start) != primary
                && seen.insert(head.start)
            {
                out.push((start + head.start, end));
            }
            if !runners {
                continue;
            }
            for k in argv_commands(&walk.spans, &toks, r) {
                let Some(&(at, _)) = walk.spans.get(k) else {
                    continue;
                };
                if !seen.insert(at) {
                    continue;
                }
                let inner = head_walk_at(&text, k, walk.spans.clone());
                let nested: Vec<usize> = inner
                    .readings
                    .iter()
                    .flat_map(|x| argv_commands(&walk.spans, &toks, x))
                    .collect();
                let stop = match nested.iter().min() {
                    Some(&j) => j
                        .checked_sub(1)
                        .and_then(|j| walk.spans.get(j))
                        .map_or(end, |&(_, b)| start + b),
                    None => end,
                };
                out.push((start + at, stop));
                if !nested.is_empty() || inner.readings.len() > 1 {
                    pending.push(inner);
                }
            }
        }
    }
    out
}

/// Word indexes where a command that an interpreter's inline script runs from
/// its own arguments may begin. A number is a script's own argument, the
/// seconds of `alarm shift`, and never a command.
fn argv_commands(spans: &[(usize, usize)], toks: &[&str], reading: &Reading) -> Vec<usize> {
    let Some(head) = &reading.head else {
        return Vec::new();
    };
    if !is_foreign(&head.name) {
        return Vec::new();
    }
    let first = spans.partition_point(|&s| s < (head.end, head.end));
    let rest = toks.get(first..).unwrap_or(&[]);
    command_starts(&head.name, rest)
        .into_iter()
        .map(|k| first + k)
        .filter(|&k| !toks.get(k).is_some_and(|t| is_wrapper_arg(t)))
        .collect()
}

/// For each of `spans`, the index of the last statement written before the one
/// it belongs to, or `None`. Other readings of a statement lie inside it, so
/// the one before a pipe is not always the one before in the list.
pub fn statements_before(spans: &[(usize, usize)]) -> Vec<Option<usize>> {
    let mut out = Vec::with_capacity(spans.len());
    let mut outer = 0usize;
    let mut past: Option<usize> = None;
    for (k, &(start, end)) in spans.iter().enumerate() {
        if past.is_none_or(|p| start >= p) {
            outer = k;
            past = Some(end);
        }
        out.push(outer.checked_sub(1));
    }
    out
}

/// The raw text of each statement.
pub fn statements(cmd: &str) -> Vec<&str> {
    statement_spans(cmd)
        .into_iter()
        .map(|(a, b)| sub(cmd, a, b))
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "statement_tests.rs"]
mod tests;
