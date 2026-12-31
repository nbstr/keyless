//! Does this write only DECLARE a name in keyless's own `config.json`? And the
//! two mechanics both KL-SWITCH arms read a document through: a bounded read
//! that never blocks, and the content an edit tool would leave on disk.
//!
//! The answer is a permission, so every uncertainty is a NO: an absent file,
//! either side unparseable or not an object, `secrets` not a map, a result past
//! the loader's bound, a duplicate key at any level, a non-finite constant, a
//! write that cannot be computed. Documents are compared PARSED, strictly by
//! type. This is `hooks/keyless_hooks/declarations.py`, where each refusal is
//! argued; no byte of what is read here leaves it.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;

use serde_json::Value;

use super::call::Call;
use super::pyjson::{self, Dups, Json};
use super::pyos;

/// `MAX_CONFIG_BYTES`, `src/config.rs`'s own bound.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// `read_bounded`: the file's text, or `None` — never a call that can block or
/// grow without bound. The descriptor is opened non-blocking and its TYPE read
/// off the descriptor before a byte is taken.
#[must_use]
pub fn read_bounded(path: &str) -> Option<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(pyos::to_path(path)?)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut blob = Vec::new();
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut blob)
        .ok()?;
    if blob.len() > MAX_CONFIG_BYTES {
        return None;
    }
    String::from_utf8(blob).ok()
}

/// One edit: `(old_string, new_string, replace_all)`.
type EditOp<'a> = (Option<&'a str>, Option<&'a str>, bool);

/// `_edit_operations`: `(old_string, new_string, replace_all)` per edit, or
/// `None` for a tool whose result is not computable from a document and a list
/// of replacements.
fn edit_operations(call: &Call) -> Option<Vec<EditOp<'_>>> {
    fn op(entry: &serde_json::Map<String, Value>) -> EditOp<'_> {
        (
            entry.get("old_string").and_then(Value::as_str),
            entry.get("new_string").and_then(Value::as_str),
            entry.get("replace_all") == Some(&Value::Bool(true)),
        )
    }
    match call.tool.as_str() {
        "Edit" => Some(vec![op(&call.input)]),
        "MultiEdit" => {
            let Some(Value::Array(edits)) = call.input.get("edits") else {
                return None;
            };
            if edits.is_empty() {
                return None;
            }
            edits.iter().map(|e| e.as_object().map(op)).collect()
        }
        _ => None,
    }
}

/// `written_content`: the content this call would leave on disk, or `None`
/// where it cannot be computed — an `old_string` absent, repeated without
/// `replace_all`, empty, or identical to its replacement.
#[must_use]
pub fn written_content(call: &Call, before: &str) -> Option<String> {
    if call.tool == "Write" {
        return call
            .input
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    let edits = edit_operations(call)?;
    if edits.is_empty() {
        return None;
    }
    let mut text = before.to_owned();
    for (old, new, every) in edits {
        let (old, new) = (old?, new?);
        if old.is_empty() || old == new {
            return None;
        }
        let occurrences = text.matches(old).count();
        if occurrences == 0 || (occurrences > 1 && !every) {
            return None;
        }
        text = if every {
            text.replace(old, new)
        } else {
            text.replacen(old, new, 1)
        };
    }
    Some(text)
}

/// `_object`: the document as a mapping, refusing a duplicate key and a
/// non-finite constant, or `None`.
fn object(text: &str) -> Option<Vec<(String, Json)>> {
    match pyjson::parse(text, Dups::Refuse, false)? {
        Json::Object(pairs) => Some(pairs),
        _ => None,
    }
}

/// `_same`: deep equality in which no JSON type stands in for another.
fn same(left: &Json, right: &Json) -> bool {
    match (left, right) {
        (Json::Object(a), Json::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(k, v)| {
                    b.iter()
                        .find(|(kb, _)| kb == k)
                        .is_some_and(|(_, w)| same(v, w))
                })
        }
        (Json::Array(a), Json::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y))
        }
        (Json::Float(a), Json::Float(b)) => a == b,
        _ => left == right,
    }
}

/// `adds_only_names`: true only where `after` is `before` plus one or more NEW
/// keys under `secrets`, and the same document in every other respect.
#[must_use]
pub fn adds_only_names(before_text: &str, after_text: &str) -> bool {
    if after_text.len() > MAX_CONFIG_BYTES {
        return false;
    }
    let (Some(before), Some(after)) = (object(before_text), object(after_text)) else {
        return false;
    };
    let names = |doc: &[(String, Json)]| match doc.iter().find(|(k, _)| k == "secrets") {
        None => Some(Vec::new()),
        Some((_, Json::Object(pairs))) => Some(pairs.clone()),
        Some(_) => None,
    };
    let (Some(declared), Some(gained)) = (names(&before), names(&after)) else {
        return false;
    };
    let rest = |doc: &[(String, Json)]| {
        Json::Object(
            doc.iter()
                .filter(|(k, _)| k != "secrets")
                .cloned()
                .collect(),
        )
    };
    if !same(&rest(&before), &rest(&after)) {
        return false;
    }
    let find = |pairs: &[(String, Json)], name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    for (name, route) in &declared {
        match find(&gained, name) {
            Some(now) if same(route, &now) => {}
            _ => return false,
        }
    }
    gained
        .iter()
        .all(|(name, route)| find(&declared, name).is_some() || matches!(route, Json::Object(_)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
#[path = "declarations_tests.rs"]
mod tests;
