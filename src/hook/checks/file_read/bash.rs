//! KL-FILE on a shell command: the operands of every statement, in five views
//! of the same command, each of which closes a bypass the others cannot see.
//! The Python module's `_bash_deny` and `_scan_statements`, rule for rule; the
//! reasoning behind each rule is written there.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::super::{detail, names_for, prefix, strings};
use super::message::{deny_text, provenance, statement_sentence};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::{self, Host, Raised};
use crate::hook::secretpaths::{Judge, resolve};
use crate::hook::shell::{
    EXPAND_LIMIT, Lists, REMOTE_FS, delegated_heads, expand_local_assignments,
    file_operands_spanned, flatten_substitutions, head_of, is_unmistakable_regex, keeps_glob,
    local_shell_payloads, pattern_token_start, statements, strip_heredocs, substitution_payloads,
    words,
};
use crate::hook::verdict::Opinion;

/// How deep `substitution_payloads` and `local_shell_payloads` follow nesting,
/// their Python default.
const PAYLOAD_DEPTH: usize = 2;

/// The deny for a shell command that reads a protected file, or `None`.
///
/// # Errors
///
/// Where Python's raises: a ported path function, on its own terms.
pub fn bash_deny(call: &Call, cfg: &Config, host: &Host) -> Result<Option<Opinion>, Raised> {
    let cmd = call.command.as_str();
    if pyos::strip(cmd).is_empty() {
        return Ok(None);
    }
    // Heredoc bodies are blanked once, here, before any view is derived, and
    // each view is labelled, because which one fired is half of the answer to
    // "was this operand ever a path".
    let base = strip_heredocs(cmd);
    let mut views: Vec<(&str, String)> = vec![
        ("the command as written", base.clone()),
        (
            "the command with its local variable assignments expanded",
            expand_local_assignments(&base, EXPAND_LIMIT),
        ),
        (
            "the command with its `$( … )` substitutions flattened",
            flatten_substitutions(&base),
        ),
    ];
    views.extend(
        substitution_payloads(&base, PAYLOAD_DEPTH)
            .into_iter()
            .map(|text| {
                (
                    "the body of a `$( … )` command substitution",
                    text.to_owned(),
                )
            }),
    );
    views.extend(
        local_shell_payloads(&base, PAYLOAD_DEPTH)
            .into_iter()
            .map(|text| ("the code handed to a shell (`-c` or `eval`)", text)),
    );
    // One judge for every view: they repeat each other's statements, and a
    // candidate's answer does not change between them.
    let mut judge = Judge::new(&call.cwd, &cfg.protected, &cfg.allowed, host);
    let mut seen: HashSet<&str> = HashSet::new();
    for (label, text) in &views {
        if !seen.insert(text.as_str()) {
            continue;
        }
        if let Some(hit) = scan_statements(text, call, cfg, label, &mut judge, host)? {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

/// The first protected operand of any statement of `text`, as a deny.
fn scan_statements(
    text: &str,
    call: &Call,
    cfg: &Config,
    view: &str,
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
    for stmt in statements(text) {
        let own_head = head_of(stmt);
        let mut head = own_head.clone();
        if !head.is_empty() && non_readers.contains(&head.as_str()) {
            // A command that cannot put a file's content on stdout, unless it
            // RUNS one: then the statement is judged by what it runs.
            // Every program it runs counts: `-exec ls {} \; -exec cat {} \;`
            // is judged by `cat`.
            let Some(delegate) = delegated_heads(stmt)
                .into_iter()
                .find(|h| !non_readers.contains(&h.as_str()))
            else {
                continue;
            };
            head = delegate;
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
        for (cand, tok_start) in file_operands_spanned(stmt, &head, &interpreters) {
            // For an ordinary pattern token only the glob expansion is
            // withheld, never the literal match; only an unmistakable regex
            // drops the candidate whole.
            let from_pattern = pattern_start == Some(tok_start);
            if from_pattern && regex_only {
                continue;
            }
            let word = word_end
                .get(&tok_start)
                .and_then(|end| body.get(tok_start..*end))
                .unwrap_or("");
            let globbed = keeps_glob(word, &[own_head.as_str(), head.as_str()]);
            let Some(protection) =
                judge.is_protected(&cand, !remote_fs && !from_pattern && globbed)?
            else {
                continue;
            };
            // The deny fires either way; resolution only decides whether the
            // refusal can also name what the file declares.
            let (names, note) = match resolve(&cand, &call.cwd, host)? {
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

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "../file_read_bash_tests.rs"]
mod tests;
