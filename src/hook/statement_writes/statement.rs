//! One shell statement, read for what it writes: its redirects, whether its
//! head is a pure reader, and the program it hands an interpreter. The
//! `Statement` class and `statements_of` of
//! `hooks/keyless_hooks/statement_writes.py`.

use std::sync::LazyLock;

use regex::Regex;

use super::namer::program_writes;
use super::operands::{self, Operand};
use super::{is_reader, redirect_targets};
use crate::hook::programs::{Program, program_of};
use crate::hook::pyos::{Host, Raised};
use crate::hook::shell::produced_program;
use crate::hook::shell::program_source::doc_for;
use crate::hook::shell::text::{py_strip, sub};
use crate::hook::shell::{
    Heredoc, Names, candidate_operands, file_operands_spanned, head_of, heredocs, statement_spans,
};

/// One statement and what it writes.
#[derive(Debug, Clone)]
pub struct Statement {
    pub text: String,
    pub head: String,
    pub redirected: Vec<String>,
    /// `> $(…)`: the target is decided at run time.
    pub computed: bool,
    pub reader: bool,
    pub program: Option<Program>,
}

impl Statement {
    #[must_use]
    pub fn new(text: &str, head: &str, program: Option<Program>) -> Self {
        let redirected = redirect_targets(text);
        let computed = redirected.iter().any(|target| {
            let t = target.trim_start_matches('"');
            t.starts_with("$(") || t.starts_with('`')
        });
        Statement {
            text: text.to_owned(),
            head: head.to_owned(),
            computed,
            reader: is_reader(head, text),
            redirected,
            program,
        }
    }

    /// `operands`: (candidate, token offset or `None`) for every string that
    /// could name a file — the statement's own words, and the program's text.
    #[must_use]
    pub fn operands(&self, interpreters: &dyn Names) -> Vec<(String, Option<usize>)> {
        let mut out: Vec<(String, Option<usize>)> =
            file_operands_spanned(&self.text, &self.head, interpreters)
                .into_iter()
                .map(|(cand, start)| (cand, Some(start)))
                .collect();
        out.extend(super::scripts::script_operands(&self.text, &self.head));
        if self.computed {
            for target in &self.redirected {
                let blanked = target
                    .replace("$(", "  ")
                    .replace([')', '`', '"', '\''], " ");
                out.extend(
                    candidate_operands(&blanked)
                        .into_iter()
                        .map(|cand| (cand.to_owned(), None)),
                );
            }
        }
        if let Some(program) = &self.program {
            out.extend(program.candidates().into_iter().map(|cand| (cand, None)));
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|item| seen.insert(item.clone()));
        out
    }

    /// `writes`: is `cand` written? `path` is what it resolves to, or `None`
    /// when it does not resolve; `protected(path)` names every file the caller
    /// guards, for a program string that resolves where `cand` could not.
    ///
    /// # Errors
    ///
    /// Where resolving a word raises.
    pub fn writes(
        &self,
        cand: &str,
        start: Option<usize>,
        path: Option<&str>,
        cwd: &str,
        protected: &dyn Fn(&str) -> bool,
        host: &Host,
    ) -> Result<bool, Raised> {
        if self.computed || self.redirected.iter().any(|t| t == cand) {
            return Ok(true);
        }
        let op = Operand {
            cand,
            start,
            path,
            cwd,
        };
        if let Some(verdict) = operands::writes(&self.text, &self.head, &op, host)? {
            return Ok(verdict);
        }
        if let Some(program) = &self.program {
            return program_writes(program, cand, path, cwd, protected, host);
        }
        Ok(!self.reader)
    }
}

/// `_OPENER` (`shellview.HEREDOC_OPEN`): the delimiter a here-document opener
/// names, group 2.
static OPENER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"<<-?[\s\x1C-\x1F]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)"#).ok());

/// `_doc`: the here-document this statement opens, matched on the opener line
/// and failing that on the delimiter. Each document is handed out once.
fn take_doc<'d>(stmt: &str, docs: &'d [Heredoc], used: &mut [bool]) -> Option<&'d Heredoc> {
    if !stmt.contains("<<") {
        return None;
    }
    let unused: Vec<usize> = (0..docs.len())
        .filter(|&k| !used.get(k).copied().unwrap_or(true))
        .collect();
    let candidates: Vec<&Heredoc> = unused.iter().filter_map(|&k| docs.get(k)).collect();
    let mut found = doc_for(stmt, &candidates).and_then(|i| unused.get(i).copied());
    if found.is_none() {
        let tag = OPENER
            .as_ref()
            .and_then(|re| re.captures(stmt))
            .and_then(|m| m.get(2))
            .map(|m| m.as_str().to_owned());
        if let Some(tag) = tag {
            found = unused
                .iter()
                .copied()
                .find(|&k| docs.get(k).is_some_and(|d| d.tag == tag));
        }
    }
    let k = found?;
    if let Some(slot) = used.get_mut(k) {
        *slot = true;
    }
    docs.get(k)
}

/// `statements_of`: the statements of `text`, with each interpreter's program
/// recovered. `raw` is the unblanked text the here-document bodies are read
/// from.
#[must_use]
pub fn statements_of(text: &str, raw: &str) -> Vec<Statement> {
    let spans = statement_spans(text);
    let texts: Vec<&str> = spans.iter().map(|&(a, b)| sub(text, a, b)).collect();
    let heads: Vec<String> = texts.iter().map(|s| head_of(s)).collect();
    let docs = heredocs(raw);
    let mut used = vec![false; docs.len()];
    let progs: Vec<Option<Program>> = texts
        .iter()
        .zip(&heads)
        .map(|(stmt, head)| program_of(stmt, head, take_doc(stmt, &docs, &mut used)))
        .collect();
    let mut out: Vec<Statement> = Vec::with_capacity(texts.len());
    for (index, ((stmt, head), program)) in texts.iter().zip(&heads).zip(progs).enumerate() {
        let piped = index > 0
            && spans.get(index - 1).zip(spans.get(index)).is_some_and(
                |(&(_, prev_end), &(start, _))| {
                    matches!(py_strip(sub(text, prev_end, start)), "|" | "|&")
                },
            );
        let program = match program {
            Some(p) if p.stdin() && piped => {
                let producer = texts.get(index - 1).copied().unwrap_or_default();
                let producer_head = heads.get(index - 1).map_or("", String::as_str);
                Some(p.fed(produced_program(producer, producer_head)))
            }
            other => other,
        };
        let mut statement = Statement::new(stmt, head, program);
        if index > 0 {
            let prev_computed = out.get(index - 1).is_some_and(|s| s.computed);
            let prev_text = texts.get(index - 1).copied().unwrap_or_default();
            let trimmed = prev_text.trim_end_matches(crate::hook::shell::text::py_space);
            if prev_computed && (trimmed.ends_with("$(") || trimmed.ends_with('`')) {
                statement.computed = true;
            }
        }
        out.push(statement);
    }
    // `for n in $(jq … <config>)`: see `loops`.
    for index in 0..out.len() {
        if out.get(index).is_some_and(|s| !s.reader)
            && super::loops::reads_its_list(index, &out)
            && let Some(stmt) = out.get_mut(index)
        {
            stmt.reader = true;
        }
    }
    out
}
