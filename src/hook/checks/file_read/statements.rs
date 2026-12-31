//! KL-FILE's judgement of one text's statements: which operand names a
//! protected file, from which of the directories a statement may run in.

use std::collections::HashMap;

use serde_json::Value;

use super::super::{detail, names_for, prefix, strings};
use super::member_reads::blank_member_reads;
use super::message::{deny_text, provenance, statement_sentence};
use super::option_roles::{Role, option_value_roles};
use crate::hook::config::Config;
use crate::hook::cwdwalk::Walk;
use crate::hook::filetexts::Binder;
use crate::hook::printed::prints_operands;
use crate::hook::pyos::{Host, Raised};
use crate::hook::secretpaths::{Judge, Protection, resolve};
use crate::hook::shell::text::sub;
use crate::hook::shell::{
    Lists, REMOTE_FS, delegated_heads, file_operands_spanned, head_of, is_unmistakable_regex,
    keeps_glob, pattern_token_start, statement_spans, strip_heredocs, words,
};
use crate::hook::verdict::Opinion;

#[cfg(test)]
thread_local! {
    /// How many times this thread asked whether a word keeps its glob.
    pub(super) static GLOB_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `_protected_from`: the protection and the directory this operand names a
/// protected file from, or `None` and the first directory. Where several
/// match, one that HOLDS the file is reported, because the message says what
/// the file declares.
fn protected_from<'d>(
    cand: &str,
    cwds: &'d [String],
    judge: &mut Judge<'_>,
    expand_globs: bool,
    host: &Host,
) -> Result<Option<(Protection, &'d str)>, Raised> {
    let mut found = None;
    for cwd in cwds {
        let Some(protection) = judge.is_protected(cand, cwd, expand_globs)? else {
            continue;
        };
        let target = resolve(cand, cwd, host)?.unwrap_or_default();
        if names_for(&target).1 != "unreadable" {
            return Ok(Some((protection, cwd.as_str())));
        }
        if found.is_none() {
            found = Some((protection, cwd.as_str()));
        }
    }
    Ok(found)
}

/// `_scan_statements`: the first statement of `text` that reads a protected
/// file, refused. `script` is `None` for a text of the call itself; for a text
/// read out of a script file it puts that script's own variables into a
/// statement, and only a program that prints the files it names is judged.
/// `judge` is the call's, shared by every text and view it reads.
pub(super) fn scan_statements(
    text: &str,
    cfg: &Config,
    walk: &Walk,
    view: &str,
    script: Option<&Binder>,
    judge: &mut Judge<'_>,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let non_readers = strings(&cfg.non_readers);
    let interpreters = strings(&cfg.interpreters);
    let pattern_tools = strings(&cfg.pattern_tools);
    let pattern_subcommands = strings(&cfg.pattern_subcommands);
    let lists = Lists {
        interpreters: &interpreters,
        pattern_tools: &pattern_tools,
        pattern_subcommands: &pattern_subcommands,
    };
    for (begin, end) in statement_spans(text) {
        let stmt = match script {
            Some(bind) => bind.apply(sub(text, begin, end)),
            None => sub(text, begin, end).to_owned(),
        };
        let stmt = stmt.as_str();
        let own_head = head_of(stmt);
        let mut head = own_head.clone();
        if !head.is_empty() && non_readers.contains(&head.as_str()) {
            // A command that cannot put a file's content on stdout, unless it
            // RUNS one: then the statement is judged by every program it runs.
            let Some(delegate) = delegated_heads(stmt)
                .into_iter()
                .find(|h| !non_readers.contains(&h.as_str()))
            else {
                continue;
            };
            head = delegate;
        }
        if script.is_some() && !prints_operands(stmt, &head) {
            continue;
        }
        // The PATTERN argument of a pattern tool is not a path and its
        // metacharacters are not a glob; identified by offset, not by text.
        let pattern_start = pattern_token_start(stmt, &head, lists);
        let regex_only = is_unmistakable_regex(stmt, pattern_start);
        // A glob reaching a head that runs on another filesystem opens nothing
        // here.
        let remote_fs = REMOTE_FS.contains(&head.as_str());
        let body = strip_heredocs(stmt);
        let word_end: HashMap<usize, usize> = words(&body).into_iter().collect();
        let cwds = walk.at(begin);
        let roles = option_value_roles(stmt, &head);
        // Outside its string literals, inline JavaScript or Python spells no
        // path: `s.env` there is a property.
        let code = blank_member_reads(stmt, &head);
        // Asked once per WORD: a long quoted program yields a candidate per
        // fragment, and reading the word again for each is quadratic.
        let mut globs: HashMap<usize, bool> = HashMap::new();
        for (cand, tok_start) in file_operands_spanned(&code, &head, &interpreters) {
            let role = roles.get(&tok_start).copied();
            if role == Some(Role::Message) {
                continue;
            }
            // For an ordinary pattern token only the glob expansion is
            // withheld, never the literal match; only an unmistakable regex
            // drops the candidate whole.
            let from_pattern = pattern_start == Some(tok_start);
            if from_pattern && regex_only {
                continue;
            }
            let globbed = *globs.entry(tok_start).or_insert_with(|| {
                #[cfg(test)]
                GLOB_READS.with(|n| n.set(n.get() + 1));
                let word = word_end
                    .get(&tok_start)
                    .and_then(|end| body.get(tok_start..*end))
                    .unwrap_or("");
                keeps_glob(word, &[own_head.as_str(), head.as_str()])
            });
            let expand = !remote_fs && !from_pattern && role != Some(Role::Pattern) && globbed;
            let Some((protection, cwd)) = protected_from(&cand, cwds, judge, expand, host)? else {
                continue;
            };
            // The deny fires either way; resolution only decides whether the
            // refusal can also name what the file declares.
            let (names, note) = match resolve(&cand, cwd, host)? {
                Some(resolved) if !resolved.is_empty() => names_for(&resolved),
                _ => (Vec::new(), "unresolvable path"),
            };
            let shown_head = if head.is_empty() {
                "unrecognised"
            } else {
                head.as_str()
            };
            let sentence = statement_sentence(view, &head, cfg);
            let message = deny_text(
                &cand,
                &protection.pattern,
                &names,
                note,
                &format!("command (`{shown_head}`)"),
                Some(&provenance(&protection, &cand, Some(&sentence))),
                host,
            )?;
            return Ok(Some(Opinion::Deny {
                message,
                detail: detail(vec![
                    ("operand", Value::String(prefix(&cand, 120))),
                    ("pattern", Value::String(protection.pattern.clone())),
                    ("head", Value::String(prefix(&head, 40))),
                    ("names", Value::from(names.len())),
                    (
                        "origin",
                        Value::String(protection.origin.as_str().to_owned()),
                    ),
                    ("view", Value::String(view.to_owned())),
                ]),
            }));
        }
    }
    Ok(None)
}
