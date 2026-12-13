//! Statements: where a shell begins reading a new command.

use super::heredoc::stripped;
use super::lookarounds::keyword_cuts;
use super::text::{Chars, py_strip, sub};

/// The byte offset just past a `$(( … ))` expansion or a `(( … ))` arithmetic
/// command starting at byte `i`, or 0. Neither contains a command.
///
/// Bash reads `$((` as arithmetic when the parenthesis it opens at `((` closes
/// as a `))` pair. When it does not (`$((cmd) arg)`, a subshell inside a
/// command substitution) bash falls back to a command substitution, and so does
/// this: only a genuine `))` close is skipped, so `$((op read x) )` stays a
/// command. An unterminated `$((` is left to the substitution scan too, the
/// direction that reads MORE as a command, never less.
///
/// Every character it tests is ASCII, so it walks bytes: a byte inside a
/// multi-byte character is never `$`, `(` or `)`.
pub fn arithmetic_end(text: &str, i: usize) -> usize {
    let bytes = text.as_bytes();
    let rest = bytes.get(i..).unwrap_or(&[]);
    let mut j = if rest.starts_with(b"$((") {
        i + 3
    } else if rest.starts_with(b"((") {
        i + 2
    } else {
        return 0;
    };
    let mut depth = 2usize;
    while let Some(&c) = bytes.get(j) {
        if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
            if depth == 1 {
                // The inner `(` of `$((` just closed. Arithmetic only if the
                // outer one closes immediately after it.
                return if bytes.get(j + 1) == Some(&b')') {
                    j + 2
                } else {
                    0
                };
            }
        }
        j += 1;
    }
    0
}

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
            break;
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
            spans.push((t.byte(start), t.byte(end)));
        }
    }
    spans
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
