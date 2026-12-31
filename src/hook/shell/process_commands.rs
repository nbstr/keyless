//! The commands the foreign programs in a text hand to a process API, for
//! [`super::executed::command_texts`] to read as command lines.
//!
//! A program reaches its interpreter as inline code, a here-string, a
//! here-document, or text piped in by `echo`, `printf` or `cat <<EOF`;
//! [`super::program_source`] recovers it and [`super::process_calls`] says
//! which of its calls start a process.

use super::Names;
use super::head::head_of;
use super::heredoc::{Heredoc, stripped};
use super::process_calls::{may_start_a_process, shell_commands};
use super::program_source::{LANGUAGE, doc_for, language_of, source_of};
use super::shellword::produced_program;
use super::statement::{statement_spans, statements_before};
use super::text::{py_strip, sub};

/// The commands the foreign programs in `text` hand to a process API. `docs`
/// are the here-documents of `text`.
pub fn process_commands(text: &str, docs: &[Heredoc], interpreters: &dyn Names) -> Vec<String> {
    process_commands_at(text, docs, interpreters)
        .into_iter()
        .map(|(_, command)| command)
        .collect()
}

/// `[(offset, command)]`: [`process_commands`], each with the byte offset of
/// the statement that hands it on, which is where it runs.
pub fn process_commands_at(
    text: &str,
    docs: &[Heredoc],
    interpreters: &dyn Names,
) -> Vec<(usize, String)> {
    // Both tests come before any pattern is built: compiling them costs every
    // call that runs no other language.
    if !LANGUAGE.iter().any(|(head, _)| text.contains(head)) || !may_start_a_process(text) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut view: Option<String> = None;
    let spans = statement_spans(text);
    let mut unused: Vec<&Heredoc> = docs.iter().collect();
    let before = statements_before(&spans);
    for (idx, &(start, end)) in spans.iter().enumerate() {
        let stmt = sub(text, start, end);
        let head = head_of(stmt);
        if language_of(&head).is_none() || !interpreters.has(&head) {
            continue;
        }
        let doc = take_doc(stmt, &mut unused);
        let Some(mut source) = source_of(stmt, &head, doc) else {
            continue;
        };
        let fed_by = if source.stdin {
            before.get(idx).copied().flatten()
        } else {
            None
        };
        if let Some(k) = fed_by
            && let (Some(&(k_start, k_end)), Some(&(next, _))) = (spans.get(k), spans.get(k + 1))
        {
            let view = view.get_or_insert_with(|| stripped(text));
            if matches!(py_strip(sub(view, k_end, next)), "|" | "|&") {
                source = source.fed(fed_through(sub(text, k_start, k_end), &mut unused));
            }
        }
        for code in &source.texts {
            out.extend(
                shell_commands(source.language, code)
                    .into_iter()
                    .map(|command| (start, command)),
            );
        }
    }
    out
}

/// The here-document `stmt` opens, removed from `unused` so no later statement
/// claims it.
fn take_doc<'d>(stmt: &str, unused: &mut Vec<&'d Heredoc>) -> Option<&'d Heredoc> {
    let k = doc_for(stmt, unused)?;
    (k < unused.len()).then(|| unused.remove(k))
}

/// The program a statement writes into a pipe: a `cat` here-document's body,
/// or what an `echo` or `printf` prints.
fn fed_through(producer: &str, unused: &mut Vec<&Heredoc>) -> Option<String> {
    let head = head_of(producer);
    if head == "cat" {
        return take_doc(producer, unused).map(|doc| doc.body.clone());
    }
    produced_program(producer, &head)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "process_commands_tests.rs"]
mod tests;
