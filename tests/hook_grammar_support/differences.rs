//! The calls on which the Rust grammar is allowed to differ from Python, each
//! with the issue that tracks closing the gap.
//!
//! `tests/hook_grammar/differences.json` lists them, one entry per call, keyed
//! by the corpus file, the function, its text and its other arguments. The list
//! is enforced in both directions, so it cannot outlive what it excuses or hide
//! anything it does not name:
//!
//! - a call that disagrees and is not listed fails the harness;
//! - a listed call that agrees, or that is no longer in the corpus, fails it too.
//!
//! Every entry names an issue. The list is regenerated, never edited by hand, by
//! running the harness with `KEYLESS_GRAMMAR_DIFFERENCES_OUT=<dir>`: each corpus
//! then writes the disagreements it found to `<dir>/<corpus>.json` instead of
//! failing on them, for a person to review and copy in.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{Disagreement, read};

/// The issue a dumped entry cites. It names the last change carried here;
/// point it at the issue of the change being ported before dumping a new list.
pub const ISSUE: &str = "nbstr/keyless#145";

/// A call's identity: what it was called with, not what it answered.
pub fn key(file: &str, function: &str, text: Option<&str>, rest: &Value) -> String {
    json!([file, function, text, rest]).to_string()
}

/// The listed calls for one corpus file, by key.
pub fn listed(file: &str) -> BTreeSet<String> {
    let all: Value = serde_json::from_str(&read("differences.json"))
        .expect("GRAMMAR CORPUS CORRUPT: differences.json does not parse");
    let entries = all["differences"]
        .as_array()
        .expect("GRAMMAR CORPUS CORRUPT: differences.json has no list");
    entries
        .iter()
        .filter(|e| e["file"] == file)
        .map(|e| {
            assert!(
                e["issue"].as_str().is_some_and(|i| !i.is_empty()),
                "a listed difference names no issue: {e}"
            );
            key(
                file,
                e["fn"].as_str().expect("an entry names a function"),
                e["text"].as_str(),
                &e["args"],
            )
        })
        .collect()
}

/// One entry, in the file's own shape.
pub fn entry(file: &str, d: &Disagreement) -> Value {
    json!({
        "file": file,
        "fn": d.function,
        "text": d.text,
        "args": d.rest,
        "issue": ISSUE,
    })
}
