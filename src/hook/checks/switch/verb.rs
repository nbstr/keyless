//! The off-switch verb, `keyless disable|uninstall`, and the pack's own
//! uninstallers: `hooks/uninstall.sh`, and `install.py`/`install.sh` with
//! `--uninstall`, run directly or handed to an interpreter. A help invocation
//! is not the act.

use serde_json::Value;

use super::messages::{Kind, message};
use super::{collapse, deny};
use crate::hook::shell::text::sub;
use crate::hook::shell::{
    command_texts, expand_local_assignments, head_of, head_or_wrapper, rest_after_head, statements,
    tokens, unquote, words,
};
use crate::hook::verdict::Opinion;

const HELP_TOKENS: &[&str] = &["--help", "-h", "-?"];
/// Flags `keyless` takes before the verb that consume the word after them.
const TAKES_VALUE: &[&str] = &["--config", "--audit"];

/// `_keyless_verb`: the word `keyless` acts on, past every global flag.
fn keyless_verb(rest: &str) -> &str {
    let toks = tokens(rest);
    let mut i = 0;
    while let Some(&tok) = toks.get(i) {
        if TAKES_VALUE.contains(&tok) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        return tok;
    }
    ""
}

fn is_keyless_help(rest: &str) -> bool {
    tokens(rest).iter().any(|t| HELP_TOKENS.contains(t)) || keyless_verb(rest) == "help"
}

/// `_keyless_disable_hit`.
pub(super) fn keyless_disable_hit(stmt: &str) -> bool {
    if collapse(&head_of(stmt)) != "keyless" {
        return false;
    }
    let rest = rest_after_head(stmt);
    if is_keyless_help(rest) {
        return false;
    }
    matches!(
        collapse(keyless_verb(rest)).as_str(),
        "disable" | "uninstall"
    )
}

/// `_raw_head`: the head token exactly as written, leading path and all.
fn raw_head(stmt: &str) -> &str {
    let Some(head) = head_or_wrapper(stmt) else {
        return "";
    };
    if head.name.is_empty() {
        return "";
    }
    words(stmt)
        .into_iter()
        .find(|&(_, stop)| stop == head.end)
        .map_or("", |(start, stop)| sub(stmt, start, stop))
}

/// `_first_operand`: the first non-flag word, unquoted.
fn first_operand(rest: &str) -> &str {
    words(rest)
        .into_iter()
        .map(|(a, b)| sub(rest, a, b))
        .find(|tok| !tok.starts_with('-'))
        .map_or("", unquote)
}

/// `_uninstaller_hit`.
pub(super) fn uninstaller_hit(stmt: &str, head: &str, interpreters: &[&str]) -> bool {
    let rest = rest_after_head(stmt);
    let target = if interpreters.contains(&head) {
        first_operand(rest)
    } else {
        unquote(raw_head(stmt))
    };
    let target = target.replace('\\', "");
    if target.is_empty() {
        return false;
    }
    if target.ends_with("hooks/uninstall.sh") {
        return true;
    }
    let base = target.rsplit('/').next().unwrap_or_default();
    if base == "install.py" || base == "install.sh" {
        return tokens(rest).contains(&"--uninstall");
    }
    false
}

/// The refusal for one statement that is the verb or an uninstaller.
pub(super) fn statement_hit(stmt: &str, interpreters: &[&str]) -> Option<Opinion> {
    if keyless_disable_hit(stmt) {
        return Some(deny(
            message(Kind::Switch),
            vec![("shape", Value::String("keyless-verb".into()))],
        ));
    }
    if uninstaller_hit(stmt, &head_of(stmt), interpreters) {
        return Some(deny(
            message(Kind::Uninstall),
            vec![("shape", Value::String("uninstaller".into()))],
        ));
    }
    None
}

/// `_scan_disable_and_uninstall`, over the command, its assignments resolved,
/// and every text the shell runs.
pub(super) fn scan(cmd: &str, base: &str, interpreters: &[&str]) -> Option<Opinion> {
    let mut texts = vec![base.to_owned(), expand_local_assignments(base, 64)];
    texts.extend(command_texts(cmd, &interpreters));
    texts
        .iter()
        .flat_map(|text| statements(text))
        .find_map(|stmt| statement_hit(stmt, interpreters))
}
