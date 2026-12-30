//! A sealed run, as the vault gates read it: which command it seals, and when
//! a seal stops counting.
//!
//! `keyless run --sealed … -- <cmd>` withholds every byte `<cmd>` writes to
//! stdout and stderr, so a print verb inside one cannot put a value in this
//! transcript, which is the only thing KL-VAULT and KL-RUNNER refuse it for.
//! They lift for an act inside a seal, and only there. Three things decide
//! whether a seal counts: the seal is read off the GRAMMAR, never the word;
//! a call that shadows `keyless` with a function or alias has no seal that
//! counts; and a seal does not count while its command writes output to a
//! file ([`escapes`]). This is `hooks/keyless_hooks/seal.py`, where each rule
//! is argued.

mod escapes;

pub use escapes::escapes;

use std::sync::LazyLock;

use regex::Regex;

use crate::hook::shell::patterns::SPACE;
use crate::hook::shell::text::{from, py_space, py_strip, sub};
use crate::hook::shell::{head_of, rest_after_head, stripped, unquote, words};

/// `keyless` options that take a separate operand, globally or on `run`.
const KEYLESS_VALUED: &[&str] = &["-s", "--secret", "--config", "--audit", "--env"];

const SEAL_FLAG: &str = "--sealed";

/// `_REDIRECT_OP`, `\d*(?:&>>|&>|>>|>\||>&|<>|>)`: the operators that open a
/// file for writing. Every one holds `>`, so a word without one never builds
/// the pattern.
static REDIRECT_OP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\d*(?:&>>|&>|>>|>\||>&|<>|>)").ok());

/// `_SHADOW`: `keyless()`, `function keyless`, and `alias keyless=…`.
static SHADOW: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?m)(?:^|[{SPACE};&|(])(?:function[ \t]+keyless\b|keyless[ \t]*\([{SPACE}]*\)|alias[ \t]+(?:-[^{SPACE}]+[ \t]+)*keyless=)"
    ))
    .ok()
});

/// Every compiled pattern here, for the test that holds them compilable.
#[cfg(test)]
pub(crate) fn patterns() -> [(&'static str, &'static LazyLock<Option<Regex>>); 2] {
    [("REDIRECT_OP", &REDIRECT_OP), ("SHADOW", &SHADOW)]
}

/// The redirect operator a word opens with, `_REDIRECT_OP.match`: its end.
pub(super) fn redirect_op_end(word: &str) -> Option<usize> {
    if !word.contains('>') {
        return None;
    }
    let m = REDIRECT_OP.as_ref()?.find(word)?;
    (m.start() == 0).then_some(m.end())
}

/// Every redirect operator in `view`, `_REDIRECT_OP.finditer`.
pub(super) fn redirect_ops(view: &str) -> Vec<(usize, usize)> {
    if !view.contains('>') {
        return Vec::new();
    }
    REDIRECT_OP
        .as_ref()
        .map(|re| re.find_iter(view).map(|m| (m.start(), m.end())).collect())
        .unwrap_or_default()
}

/// A redirect the shell takes out of the argv: an operator not opening a
/// process substitution. `Some(true)` when its target is the next word.
fn argv_redirect(raw: &str) -> Option<bool> {
    let end = redirect_op_end(raw)?;
    if raw.get(end..end + 1) == Some("(") {
        return None;
    }
    Some(end == raw.len())
}

/// `keyless_run_tail`: the child command `keyless run … [--] <cmd>` runs, and
/// whether the run is sealed; `("", false)` for anything else.
///
/// For a sealed run the child command is returned without the statement's own
/// redirections: they redirect keyless's fixed line, not the child's output.
pub fn keyless_run_tail(stmt: &str) -> (String, bool) {
    if head_of(stmt) != "keyless" {
        return (String::new(), false);
    }
    let rest = rest_after_head(stmt);
    let spans = words(rest);
    match child_at(rest, &spans, 0) {
        Some((at, sealed)) => (
            child(rest, spans.get(at..).unwrap_or_default(), sealed),
            sealed,
        ),
        None => (String::new(), false),
    }
}

/// `innermost_child`: the command at the end of `keyless run … -- keyless run
/// … -- <cmd>`, and whether any run on the way seals it. The stack is walked
/// word by word over one reading of the text: spelling the rest of the line
/// once per level is quadratic, and a hook that times out lets the call
/// through.
pub fn innermost_child(tail: String, seals: bool) -> (String, bool) {
    if !tail.trim_start_matches(py_space).starts_with("keyless") {
        return (tail, seals);
    }
    let spans = words(&tail);
    let mut at = 0usize;
    let mut sealed = false;
    while let Some(&(start, end)) = spans.get(at) {
        if sub(&tail, start, end) != "keyless" {
            break;
        }
        match child_at(&tail, &spans, at + 1) {
            Some((inner, seal)) if inner < spans.len() => {
                at = inner;
                sealed = sealed || seal;
            }
            _ => break,
        }
    }
    let out = if at == 0 {
        tail.clone()
    } else {
        child(&tail, spans.get(at..).unwrap_or_default(), sealed)
    };
    (out, seals || sealed)
}

/// `_child_at`: the index of the child command's first word, and whether the
/// run is sealed, for `keyless`'s arguments from word `first`; `None` when
/// they run nothing.
fn child_at(rest: &str, spans: &[(usize, usize)], first: usize) -> Option<(usize, bool)> {
    let mut seen_run = false;
    let mut sealed = false;
    let mut takes_value = false;
    for (idx, &(start, end)) in spans.iter().enumerate().skip(first) {
        let raw = sub(rest, start, end);
        let tok = unquote(raw);
        if takes_value {
            takes_value = false;
            continue;
        }
        if let Some(next_is_target) = argv_redirect(raw) {
            takes_value = next_is_target;
            continue;
        }
        if tok == "--" {
            return seen_run.then_some((idx + 1, sealed));
        }
        if tok.starts_with('-') {
            takes_value = KEYLESS_VALUED.contains(&tok);
            if seen_run && tok == SEAL_FLAG {
                sealed = true;
            }
            continue;
        }
        if !seen_run {
            if tok != "run" {
                // A different keyless verb; nothing it runs is a child command.
                return None;
            }
            seen_run = true;
            continue;
        }
        return Some((idx, sealed));
    }
    None
}

/// `_child`: the command from the first of `spans` on, redirections dropped
/// when sealed.
fn child(rest: &str, spans: &[(usize, usize)], sealed: bool) -> String {
    let Some(&(first, _)) = spans.first() else {
        return String::new();
    };
    if !sealed {
        return py_strip(from(rest, first)).to_owned();
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut skip = false;
    for &(start, end) in spans {
        let tok = sub(rest, start, end);
        if skip {
            skip = false;
            continue;
        }
        if let Some(next_is_target) = argv_redirect(tok) {
            skip = next_is_target;
            continue;
        }
        kept.push(tok);
    }
    kept.join(" ")
}

/// `shadows_keyless`: true when `text` defines a function or an alias named
/// `keyless`.
pub fn shadows_keyless(text: &str) -> bool {
    if text.is_empty() || !text.contains("keyless") {
        return false;
    }
    SHADOW
        .as_ref()
        .is_some_and(|re| re.is_match(&stripped(text)))
}

/// `breach`: why the seals in one call do not count, or `""` when they do.
/// One finding revokes EVERY seal in the call: a script read once is
/// attributed to the first seal that reached it.
pub fn breach(texts: &[super::texts::Text]) -> String {
    if texts.iter().any(|(text, _, _)| shadows_keyless(text)) {
        return "This command defines a function or alias named `keyless`, so \
                what `keyless run --sealed` runs here is not keyless, and its \
                seal does not lift this gate."
            .to_owned();
    }
    for (text, origin, sealed) in texts {
        if !sealed {
            continue;
        }
        let Some(target) = escapes(text).into_iter().next() else {
            continue;
        };
        let subject = match origin.as_deref().filter(|o| !o.is_empty()) {
            Some(origin) => format!("{origin}, a script the sealed command runs,"),
            None => "the sealed command".to_owned(),
        };
        return format!(
            "The command is inside `keyless run --sealed`, and {subject} sends \
             output to `{target}` — a file this session could \
             read in its next call, which is the way out of a seal. A seal \
             lifts this gate only while everything it runs writes to its \
             own stdout and stderr, or to /dev/null. Drop the redirect or \
             the `tee`, and check what the command did by its exit code \
             instead, inside the seal: `… | grep -q <pattern>`."
        );
    }
    String::new()
}
