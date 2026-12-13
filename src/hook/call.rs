//! One tool call, as every check reads it, whatever agent sent it.
//!
//! An adapter builds this from its agent's payload; nothing else does. Every
//! field is the type it claims: a field the payload lacks, or carries as the
//! wrong JSON type, is the empty value of its type, never a default a check
//! might act on. That is what the Python engine's `payload.py` guarantees, and
//! a check written against it can index nothing and unwrap nothing.

use serde_json::{Map, Value};

use super::event::Event;

/// What a tool does, which is what the checks decide on. The tool's own name
/// stays on the [`Call`] because refusal messages name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    /// Runs a command line.
    Shell,
    /// Reads one file's content.
    FileRead,
    /// Searches files' content or names.
    Search,
    /// Writes or edits a file.
    FileWrite,
    /// A tool no check has an opinion on.
    Other,
}

/// The text keys a write tool can carry, at the top level and inside a bulk
/// edit's entries. One list, so the two readers in [`Call::text_slots`] cannot
/// drift apart.
pub const TEXT_KEYS: [&str; 4] = ["content", "new_string", "new_source", "old_string"];

/// Where a credential-carrying string sits in the tool input, so a replacement
/// can be written back to exactly that place.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    /// A top-level key of the tool input.
    Top(String),
    /// `edits[index][key]`, inside a bulk edit.
    Edit(usize, String),
}

/// One tool call.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub event: Event,
    /// The agent's own name for the tool.
    pub tool: String,
    pub kind: ToolKind,
    /// The whole tool input, as the agent sent it. A rewrite replaces fields of
    /// this and nothing else.
    pub input: Map<String, Value>,
    pub command: String,
    /// `file_path`, else `notebook_path`, else `path`: the first that is a
    /// non-empty string.
    pub file_path: String,
    pub content: String,
    pub cwd: String,
    pub session_id: String,
    pub permission_mode: String,
    /// What the tool returned, on a post-tool-use call; `Null` otherwise.
    pub response: Value,
}

/// A string field of `object`, or `""`.
#[must_use]
pub fn string_field(object: &Map<String, Value>, key: &str) -> String {
    match object.get(key) {
        Some(Value::String(text)) => text.clone(),
        _ => String::new(),
    }
}

impl Call {
    /// Every top-level tool-input field that can carry a credential literal,
    /// non-empty, in [`TEXT_KEYS`] order.
    ///
    /// Named explicitly rather than "every string in the input": a check that
    /// walks the whole object rewrites fields it does not understand, and the
    /// rewrite is the dangerous half of the engine.
    #[must_use]
    pub fn text_fields(&self) -> Vec<(&'static str, &str)> {
        TEXT_KEYS
            .iter()
            .filter_map(|key| match self.input.get(*key) {
                Some(Value::String(text)) if !text.is_empty() => Some((*key, text.as_str())),
                _ => None,
            })
            .collect()
    }

    /// Every credential-carrying string with a [`Slot`] it can be written back
    /// to: the top-level fields, then each bulk-edit entry's, in order.
    ///
    /// An entry of `edits` that is not an object is skipped, never coerced: a
    /// list no check understands must survive a rewrite byte for byte.
    #[must_use]
    pub fn text_slots(&self) -> Vec<(Slot, &str)> {
        let mut slots: Vec<(Slot, &str)> = self
            .text_fields()
            .into_iter()
            .map(|(key, text)| (Slot::Top(key.to_owned()), text))
            .collect();
        let Some(Value::Array(edits)) = self.input.get("edits") else {
            return slots;
        };
        for (index, entry) in edits.iter().enumerate() {
            let Value::Object(entry) = entry else {
                continue;
            };
            for key in TEXT_KEYS {
                if let Some(Value::String(text)) = entry.get(key)
                    && !text.is_empty()
                {
                    slots.push((Slot::Edit(index, key.to_owned()), text.as_str()));
                }
            }
        }
        slots
    }

    /// The fields a rewrite replaces, applying `changes` and nothing else.
    ///
    /// A nested change rewrites one value inside one entry and carries every
    /// other key, entry, the list's length and its order over unchanged. An
    /// entry that is not an object is copied as it is. A slot that no longer
    /// resolves contributes nothing. The result names only the top-level keys
    /// that changed, so the engine's merge cannot carry a field the check never
    /// looked at.
    #[must_use]
    pub fn rebuild(&self, changes: &[(Slot, String)]) -> Map<String, Value> {
        let mut fragment = Map::new();
        let mut edit_changes: Vec<(usize, &str, &str)> = Vec::new();
        for (slot, value) in changes {
            match slot {
                Slot::Top(key) => {
                    fragment.insert(key.clone(), Value::String(value.clone()));
                }
                Slot::Edit(index, key) => edit_changes.push((*index, key, value)),
            }
        }
        if edit_changes.is_empty() {
            return fragment;
        }
        if let Some(Value::Array(edits)) = self.input.get("edits") {
            let rebuilt = edits
                .iter()
                .enumerate()
                .map(|(index, entry)| match entry {
                    Value::Object(object) => {
                        let mut merged = object.clone();
                        for (_, key, value) in edit_changes.iter().filter(|c| c.0 == index) {
                            merged.insert((*key).to_owned(), Value::String((*value).to_owned()));
                        }
                        Value::Object(merged)
                    }
                    other => other.clone(),
                })
                .collect();
            fragment.insert("edits".to_owned(), Value::Array(rebuilt));
        }
        fragment
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::string_slice, clippy::indexing_slicing)]
mod tests {
    use serde_json::{Value, json};

    use super::{Call, Slot, ToolKind};
    use crate::hook::event::Event;

    fn call(input: Value) -> Call {
        Call {
            event: Event::PreToolUse,
            tool: "MultiEdit".into(),
            kind: ToolKind::FileWrite,
            input: input.as_object().unwrap().clone(),
            command: String::new(),
            file_path: String::new(),
            content: String::new(),
            cwd: String::new(),
            session_id: String::new(),
            permission_mode: String::new(),
            response: Value::Null,
        }
    }

    #[test]
    fn slots_cover_the_top_level_and_every_object_entry_of_a_bulk_edit() {
        let c = call(json!({
            "content": "a", "old_string": "",
            "edits": [{"new_string": "b", "x": 1}, "not an object", {"old_string": "c"}]
        }));
        let slots: Vec<String> = c
            .text_slots()
            .iter()
            .map(|(slot, text)| format!("{slot:?}={text}"))
            .collect();
        assert_eq!(
            slots,
            [
                r#"Top("content")=a"#,
                r#"Edit(0, "new_string")=b"#,
                r#"Edit(2, "old_string")=c"#,
            ]
        );
    }

    #[test]
    fn a_rebuild_changes_one_value_and_carries_everything_else() {
        let c = call(json!({"edits": [{"new_string": "b", "x": 1}, "raw", {"old_string": "c"}]}));
        let fragment = c.rebuild(&[(Slot::Edit(0, "new_string".into()), "${B}".into())]);
        assert_eq!(
            Value::Object(fragment),
            json!({"edits": [{"new_string": "${B}", "x": 1}, "raw", {"old_string": "c"}]})
        );
    }

    #[test]
    fn a_slot_that_no_longer_resolves_contributes_nothing() {
        let c = call(json!({"edits": "not a list"}));
        let fragment = c.rebuild(&[(Slot::Edit(9, "new_string".into()), "x".into())]);
        assert!(fragment.is_empty());
    }
}
