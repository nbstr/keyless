//! The program a shell reads from a pipe: `echo '<cmd>' | sh`.
//!
//! A shell given no script operand and no `-c`, or given `-s`, reads its
//! program from stdin, so `echo 'railway variables' | sh` runs the print verb
//! as surely as `sh -c` does. A LITERAL producer, `echo` or `printf` with no
//! expansion, prints the program, which is read like any `-c` string. Any
//! other producer hands the shell a program nothing can read before it runs:
//! UNDECIDABLE, refused by KL-RUNNER outside a seal. `cat F | sh` is neither;
//! the scripts module reads F. This is `hooks/keyless_hooks/piped.py`.

mod printer;

use printer::literal_programs;

use super::seal::keyless_run_tail;
use crate::hook::scripts::{SHELLS, ShellOperand, shell_operand, statements_before};
use crate::hook::shell::text::{py_space, py_strip, sub};
use crate::hook::shell::{
    executed_view_with, head_of, heredocs, rest_after_head, statement_spans, statements, stripped,
    substitution_spans, words,
};

/// One shell fed from a pipe or a substitution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piped {
    /// The program text a literal printer hands it.
    Literal(String),
    /// The producer statement as written, whose output nothing can read.
    Undecidable(String),
}

/// Where a substitution's OUTPUT is run as code, beside the command word.
fn runs_its_argument(word: &str) -> bool {
    matches!(word, "eval" | "source" | ".") || SHELLS.contains(&word)
}

/// `_runs_output`: what stands at byte `at` is run as code, an argument of
/// `eval`, `source` or a shell, or the command itself when nothing but
/// keywords, `!`, wrappers and assignments stands before it and it is not glued
/// to one of them (`X=$(…)`).
fn runs_output(view: &str, at: usize, command_word: bool) -> bool {
    let head_text = sub(view, 0, at.min(view.len()));
    let before = head_text
        .rsplit([';', '&', '|', '(', '\n'])
        .next()
        .unwrap_or(head_text);
    let head = statements(before)
        .last()
        .map(|s| head_of(s))
        .unwrap_or_default();
    if !head.is_empty() {
        return runs_its_argument(&head);
    }
    command_word && before.chars().next_back().is_none_or(py_space)
}

/// `_substituted_programs`: what a literal printer hands a shell through a
/// substitution, `$(echo …)` as a command, `eval "$(echo …)"`, and
/// `sh <(echo …)`. Only a LITERAL producer counts. Each comes with the byte
/// offset of its substitution, which is where it runs.
fn substituted_programs(text: &str) -> Vec<(usize, String)> {
    let view = executed_view_with(text, &heredocs(text));
    let mut out = Vec::new();
    for (a, b, backquoted) in substitution_spans(&view) {
        let opener = a.saturating_sub(if backquoted { 1 } else { 2 });
        if runs_output(&view, opener, true) {
            let body = py_strip(sub(text, a, b));
            out.extend(
                literal_programs(body, &head_of(body))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| (a, p)),
            );
        }
    }
    let bytes = view.as_bytes();
    let mut from_at = 0;
    while let Some(start) = view
        .get(from_at..)
        .and_then(|v| v.find("<("))
        .map(|k| k + from_at)
    {
        from_at = start + 2;
        let mut depth = 1i64;
        let mut j = start + 2;
        while j < bytes.len() && depth != 0 {
            match bytes.get(j) {
                Some(b'(') => depth += 1,
                Some(b')') => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        let end = if depth == 0 { j - 1 } else { view.len() };
        let body = py_strip(sub(text, start + 2, end));
        if runs_output(&view, start, false) {
            out.extend(
                literal_programs(body, &head_of(body))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| (start, p)),
            );
        }
    }
    out
}

/// `_reads_stdin`: `None` when `stmt` is not a shell reading its program from
/// stdin; else whether it runs sealed. A `keyless run` child is followed once.
fn reads_stdin(stmt: &str) -> Option<bool> {
    let mut head = head_of(stmt);
    let mut sealed = false;
    let tail;
    let mut stmt = stmt;
    if head == "keyless" {
        let (child, seals) = keyless_run_tail(stmt);
        sealed = seals;
        tail = child;
        stmt = statements(&tail).into_iter().next()?;
        head = head_of(stmt);
    }
    if !SHELLS.contains(&head.as_str()) {
        return None;
    }
    if shell_operand(stmt) != ShellOperand::Stdin || stripped(stmt).contains('<') {
        // A script operand, `-c`, `-n`, or stdin redirected from a file or a
        // here-document, each read by its own extractor.
        return None;
    }
    Some(sealed)
}

/// `_has_operand`: the statement names an operand after its head.
fn has_operand(stmt: &str) -> bool {
    let rest = rest_after_head(stmt);
    words(rest)
        .into_iter()
        .map(|(a, b)| sub(rest, a, b))
        .any(|t| !t.is_empty() && t != "-" && !t.starts_with('-'))
}

/// `piped_programs`: `(piped, sealed)` for every shell in `text` that reads
/// its program from a pipe or a literal substitution. The scan reads
/// [`piped_programs_at`]; this is the shape the unit tests assert on.
#[cfg(test)]
pub fn piped_programs(text: &str) -> Vec<(Piped, bool)> {
    piped_programs_at(text)
        .into_iter()
        .map(|(_, piped, sealed)| (piped, sealed))
        .collect()
}

/// `piped_programs_at`: `(offset, piped, sealed)` for every shell in `text`
/// that reads its program from a pipe or a literal substitution, `offset` the
/// byte offset in `text` of the shell that runs it, which is where it runs.
pub fn piped_programs_at(text: &str) -> Vec<(usize, Piped, bool)> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<(usize, Piped, bool)> = substituted_programs(text)
        .into_iter()
        .map(|(at, p)| (at, Piped::Literal(p), false))
        .collect();
    if !text.contains('|') {
        return out;
    }
    let view = stripped(text);
    let spans = statement_spans(text);
    let before = statements_before(&spans);
    for (idx, &(start, end)) in spans.iter().enumerate().skip(1) {
        let Some(k) = before.get(idx).copied().flatten() else {
            continue;
        };
        let (Some(&(prev_start, prev_end)), Some(&(next_start, _))) =
            (spans.get(k), spans.get(k + 1))
        else {
            continue;
        };
        let between = sub(&view, prev_end, next_start);
        if between.matches('|').count() != 1 || between.contains("||") || between.contains("|&") {
            continue;
        }
        let Some(sealed) = reads_stdin(sub(text, start, end)) else {
            continue;
        };
        let producer = sub(text, prev_start, prev_end);
        let head = head_of(producer);
        if head == "cat" && has_operand(producer) {
            continue;
        }
        match literal_programs(producer, &head) {
            None => out.push((
                start,
                Piped::Undecidable(py_strip(producer).to_owned()),
                sealed,
            )),
            Some(programs) => out.extend(
                programs
                    .into_iter()
                    .map(|p| (start, Piped::Literal(p), sealed)),
            ),
        }
    }
    out
}
