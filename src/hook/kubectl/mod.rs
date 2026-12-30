//! The verb path of a `kubectl` call, with its RESOURCE TYPE read as kubectl
//! reads it.
//!
//! KL-VAULT's kubectl rows ask one question: does this call render a Secret's
//! `.data` map? The generic verb path cannot answer it. A type spelled through
//! `$`, `${…}`, `$(…)` or a backtick is decided at run time, after the hook has
//! said yes, so it is read as `secret`, the one value it could hold that the row
//! exists for. And kubectl takes flags before its verb and before its type, so
//! the flags kubectl defines as taking an operand are skipped WITH it and the
//! path is rebuilt as `<verb> <positionals>`. `kubectl get --raw <path>` naming
//! `/secrets`, or not a literal, is a Secret read too.
//!
//! This is `hooks/keyless_hooks/kubectl.py`, where the reasoning behind each
//! rule is written, held to it by `tests/hook_parity.rs`.
//!
//! debt: a call that names its objects only through `-f <file>` or `-k <dir>`
//!       has no type on the command line at all, and passes, because the file
//!       is read by kubectl after this hook has decided. Ceiling: a manifest
//!       file listing a Secret, rendered with `-o yaml`. Upgrade trigger: a
//!       transcript scan finds a rendered Secret from a `kubectl get -f`/`-k`
//!       call.

mod flags;

use flags::{FlagKind, PORTER_VALUED, flag_kind};

use super::shell::substitution_spans;
use super::shell::text::{from, sub};

/// The heads this module reads: `kubectl`, and `porter kubectl`, which hands
/// everything after its own `--` to a kubectl bound to a Porter cluster.
pub const HEADS: &[&str] = &["kubectl", "porter"];

/// The placeholder a non-literal type is rewritten to: the word the rows
/// already match.
pub const SECRET: &str = "secret";

/// More unknown flags than this ahead of the type is not a command anyone
/// types; each is tried on its own, so the bound is on work, not correctness.
const MAX_UNKNOWN: usize = 8;

/// `_literal`: `tok` with the quoting and escaping a shell would remove, or
/// `None` when something will SUBSTITUTE into it at run time.
fn literal(tok: &str) -> Option<String> {
    if tok.contains(['$', '`']) || tok.contains("{}") {
        return None;
    }
    Some(tok.replace(['"', '\'', '\\'], ""))
}

/// `_raw_path`: a `--raw` URL up to its first `?`, which is what the API
/// server routes on.
fn raw_path(raw: &str) -> &str {
    raw.find('?').map_or(raw, |cut| sub(raw, 0, cut))
}

/// `_type_is_secret`: one entry of a type list names the core Secret.
fn type_is_secret(part: &str) -> bool {
    let kind = part.split('/').next().unwrap_or(part);
    let kind = kind.split('.').next().unwrap_or(kind).to_lowercase();
    kind == "secret" || kind == "secrets"
}

/// `_list_names_secret`: a type word is unprovable, or names Secret anywhere
/// in its comma list.
fn list_names_secret(tok: &str) -> bool {
    literal(tok).is_none_or(|lit| lit.split(',').any(|p| !p.is_empty() && type_is_secret(p)))
}

/// `kubectl_args`: the words kubectl itself receives, or `None` when this is
/// not a kubectl call.
pub fn kubectl_args<'a>(head: &str, toks: &[&'a str]) -> Option<Vec<&'a str>> {
    if head == "kubectl" {
        return Some(toks.to_vec());
    }
    if head != "porter" {
        return None;
    }
    let mut i = 0;
    while let Some(tok) = toks.get(i).filter(|t| t.starts_with('-')) {
        i += if PORTER_VALUED.contains(tok) { 2 } else { 1 };
    }
    if toks.get(i) != Some(&"kubectl") {
        return None;
    }
    let rest = toks.get(i + 1..).unwrap_or_default();
    if let Some(dd) = rest.iter().position(|t| *t == "--") {
        return Some(rest.get(dd + 1..).unwrap_or_default().to_vec());
    }
    let mut out = Vec::new();
    let mut j = 0;
    while let Some(tok) = rest.get(j) {
        if PORTER_VALUED.contains(tok) {
            j += 2;
            continue;
        }
        out.push(*tok);
        j += 1;
    }
    Some(out)
}

/// `_split`: the positionals, the `--raw` operand, and the indices of the
/// UNKNOWN bare flags met while the type slot was still empty. `eats` names an
/// unknown flag to read as taking an operand in this interpretation.
fn split<'a>(args: &[&'a str], eats: Option<usize>) -> (Vec<&'a str>, Option<&'a str>, Vec<usize>) {
    let mut positionals = Vec::new();
    let mut raw = None;
    let mut unknown = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;
    while let Some(&tok) = args.get(i) {
        if after_dashdash || !tok.starts_with('-') || tok == "-" {
            positionals.push(tok);
            i += 1;
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        let kind = flag_kind(tok);
        if let Some(value) = tok.strip_prefix("--raw=") {
            raw = Some(value);
        }
        if kind == FlagKind::Valued {
            if tok == "--raw"
                && let Some(&value) = args.get(i + 1)
            {
                raw = Some(value);
            }
            i += 2;
            continue;
        }
        if kind == FlagKind::Unknown && positionals.len() <= 1 {
            unknown.push(i);
            if eats == Some(i) {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    (positionals, raw, unknown)
}

/// `_types`: which objects kubectl reads as TYPE words, the first, or every
/// one when any is `TYPE/NAME`.
fn types(objects: &[&str]) -> Vec<usize> {
    if objects
        .iter()
        .any(|o| literal(o).unwrap_or_default().contains('/'))
    {
        return (0..objects.len()).collect();
    }
    (0..objects.len().min(1)).collect()
}

/// `_path`: the path, the unknown-flag indices, and whether it reads a Secret.
fn path(args: &[&str], eats: Option<usize>) -> (String, Vec<usize>, bool) {
    let (positionals, raw, unknown) = split(args, eats);
    let Some(&first) = positionals.first() else {
        return (String::new(), unknown, false);
    };
    // `kubectl $VERB …` is decided at run time: read as the verb that renders,
    // so the row's own output-format condition still decides.
    let mut verb = if literal(first).is_none() {
        "get"
    } else {
        first
    };
    let mut objects: &[&str] = positionals.get(1..).unwrap_or_default();
    if verb == "apply" && objects.first() == Some(&"view-last-applied") {
        verb = "apply view-last-applied";
        objects = objects.get(1..).unwrap_or_default();
    }
    if let Some(raw) = raw {
        let unprovable =
            literal(raw_path(raw)).is_none_or(|lit| lit.to_lowercase().contains("/secrets"));
        if unprovable {
            return (format!("get {SECRET}"), unknown, true);
        }
    }
    let secret: Vec<usize> = types(objects)
        .into_iter()
        .filter(|&i| objects.get(i).is_some_and(|o| list_names_secret(o)))
        .collect();
    if secret.is_empty() {
        let mut words = vec![verb];
        words.extend_from_slice(objects);
        return (words.join(" "), unknown, false);
    }
    // `secret` goes directly after the verb, whichever slot held it, so one
    // row pattern reads `get pod/a secret/b` as well as `get $2`.
    let mut words = vec![verb, SECRET];
    words.extend(
        objects
            .iter()
            .enumerate()
            .filter(|(i, _)| !secret.contains(i))
            .map(|(_, o)| *o),
    );
    (words.join(" "), unknown, true)
}

/// `kubectl_path`: the canonical verb path for a kubectl call, or `None` if
/// this is not one.
///
/// A bare flag this module does not know, met before the type, may or may not
/// take the next word as its operand. Each such flag is also read the other
/// way, and a reading that finds a Secret wins: that fails toward blocking.
pub fn kubectl_path(head: &str, toks: &[&str]) -> Option<String> {
    let args = kubectl_args(head, toks)?;
    let (found, unknown, secret) = path(&args, None);
    if secret {
        return Some(found);
    }
    for &idx in unknown.iter().take(MAX_UNKNOWN) {
        let (alt, _, alt_secret) = path(&args, Some(idx));
        if alt_secret {
            return Some(alt);
        }
    }
    Some(found)
}

/// `opaque_substitutions`: `text` with every top-level `$( … )` and
/// back-quoted span replaced by the single word `$SUBST`, so a substitution in
/// an argument slot stays in that slot and reads as a value decided at run
/// time.
pub fn opaque_substitutions(text: &str) -> String {
    let mut spans = substitution_spans(text);
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    let mut out = text.to_owned();
    for &(start, end, backquoted) in spans.iter().rev() {
        let lo = start.saturating_sub(if backquoted { 1 } else { 2 });
        out = format!("{}$SUBST{}", sub(&out, 0, lo), from(&out, end + 1));
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
