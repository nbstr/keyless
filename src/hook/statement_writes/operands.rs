//! Which file operands a statement WRITES, for the programs whose write is an
//! operator on the command line rather than the program's name: `cp`, `ln`,
//! `install` and `rsync` destinations, `dd of=`, `sed` and `awk` in place or
//! through their script, and the output operands [`super::outputs`] reads.
//!
//! This is `hooks/keyless_hooks/written_operands.py`.

use super::outputs::{self, bare_operator};
use super::scripts::{awk_role, script_spans, sed_role};
use crate::hook::pyos::{Host, Raised, normpath};
use crate::hook::secretpaths::resolve;
use crate::hook::shell::patterns::is_redirect;
use crate::hook::shell::text::sub;
use crate::hook::shell::{unquote, words};

const COPIERS: &[&str] = &["cp", "ln", "install", "rsync"];
pub(super) const AWKS: &[&str] = &["awk", "gawk", "mawk", "nawk"];

/// One operand under judgment: the word, what it resolves to, and where.
pub(super) struct Operand<'a> {
    pub cand: &'a str,
    pub start: Option<usize>,
    pub path: Option<&'a str>,
    pub cwd: &'a str,
}

/// `writes`: `Some(true)` when this statement writes the operand, `Some(false)`
/// when it only reads it, `None` when this module has no opinion on `head`.
///
/// # Errors
///
/// Where resolving a word raises.
pub(super) fn writes(
    stmt: &str,
    head: &str,
    op: &Operand<'_>,
    host: &Host,
) -> Result<Option<bool>, Raised> {
    let same = |operand: &str| same(operand, op, host);
    if COPIERS.contains(&head) {
        return copier_writes(stmt, &same).map(Some);
    }
    if head == "dd" {
        for (tok, _) in toks(stmt) {
            if let Some(target) = unquote(tok).strip_prefix("of=")
                && same(target)?
            {
                return Ok(Some(true));
            }
        }
        return Ok(Some(false));
    }
    if head == "sed" {
        let spans = script_spans(stmt, sed_role);
        return Ok(Some(
            spans.inplace
                || spans.from_file
                || spans.scripts.iter().any(|(tok, s_start)| {
                    matches!((op.start, s_start), (Some(start), Some(s)) if *s <= start && start < s + tok.len())
                }),
        ));
    }
    if AWKS.contains(&head) {
        let spans = script_spans(stmt, awk_role);
        if spans.inplace || spans.from_file {
            return Ok(Some(true));
        }
        return Ok(Some(spans.scripts.first().is_some_and(|(tok, _)| {
            let program = unquote(tok);
            program.contains('>') || program.contains('|') || program.contains("system")
        })));
    }
    outputs::writes(stmt, head, &same)
}

/// `_toks`: every word after the first, with its offset.
pub(super) fn toks(stmt: &str) -> Vec<(&str, usize)> {
    words(stmt)
        .into_iter()
        .skip(1)
        .map(|(a, b)| (sub(stmt, a, b), a))
        .collect()
}

/// `_same`: is this word of the statement the operand under judgment?
fn same(operand: &str, op: &Operand<'_>, host: &Host) -> Result<bool, Raised> {
    if unquote(operand) == unquote(op.cand) {
        return Ok(true);
    }
    let target = resolve(unquote(operand), op.cwd, host)?;
    Ok(match (target, op.path) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(target), Some(path)) => normpath(&target) == normpath(path),
    })
}

/// `_copier_writes`: a source is read only when a later positional is the
/// destination AND no flag follows it.
fn copier_writes(stmt: &str, same: &dyn Fn(&str) -> Result<bool, Raised>) -> Result<bool, Raised> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut flag_after: Vec<bool> = Vec::new();
    let mut skip = false;
    for (tok, _) in toks(stmt) {
        if skip {
            skip = false;
            continue;
        }
        if is_redirect(tok) {
            skip = bare_operator(tok);
            continue;
        }
        if tok.starts_with("-t")
            || tok.starts_with("--target-directory")
            || tok == "--remove-source-files"
        {
            return Ok(true);
        }
        if tok.starts_with('-') {
            flag_after = vec![true; positionals.len()];
            continue;
        }
        positionals.push(tok);
        flag_after.push(false);
    }
    let Some((last, sources)) = positionals.split_last() else {
        return Ok(true);
    };
    if sources.is_empty() || same(last)? {
        return Ok(true);
    }
    for (index, tok) in sources.iter().enumerate() {
        if same(tok)? {
            return Ok(flag_after.get(index).copied().unwrap_or(false));
        }
    }
    Ok(true)
}
