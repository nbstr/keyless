//! What writing one entry over another does to the name.
//!
//! Pure: no file, no store, no clock. The rule that decides "is this a
//! retarget?" is a function of two entries and nothing else, which is what lets
//! it be tested on its own.

use serde_json::{Map, Value};

/// The words a declaration may carry beside its coordinates.
///
/// A label says what a name is FOR — a sentence for whoever reads the
/// config, a second variable the
/// value answers to — and never where the value is read from. That is the
/// whole distinction [`Change`] is built on: changing a label is not a
/// retarget, changing anything else is.
pub const LABELS: [&str; 2] = ["note", "var"];

/// Keep each label the old entry had and these flags did not mention, and drop
/// each label the flags cleared.
///
/// Labels only. A coordinate the flags did not mention is NOT carried over: an
/// old `reference` left beside a new `vault`/`item`/`field` would still be read
/// first, and the declaration would keep pointing where it pointed while
/// reading as moved.
pub fn carry_labels(old: Option<&Value>, new: &mut Map<String, Value>) {
    if let Some(Value::Object(old)) = old {
        for key in LABELS {
            if !new.contains_key(key)
                && let Some(value) = old.get(key)
            {
                new.insert(key.to_owned(), value.clone());
            }
        }
    }
    new.retain(|_, value| !value.is_null());
}

/// What writing `new` over `old` does to the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The name was not declared.
    Created,
    /// Byte-for-byte the same entry. Nothing is written.
    Unchanged,
    /// Only a label moved, so the value is read from exactly where it was.
    Relabelled,
    /// A coordinate moved: the same name now reads a different credential, or
    /// the same one through a different door.
    Retargeted,
}

impl Change {
    /// The word printed first on the result line and recorded as the audit
    /// row's decision. One fixed vocabulary for both, so the log can be grepped
    /// for what a person read.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Change::Created => "declared",
            Change::Unchanged => "unchanged",
            Change::Relabelled => "relabelled",
            Change::Retargeted => "retargeted",
        }
    }
}

/// Classify a change by comparing every key that is not a label.
///
/// **Every** non-label key counts, including ones this build has never heard
/// of. A key the loader ignores today may be a coordinate tomorrow, and a rule
/// that skipped it would call a move in that coordinate "only a label" — the
/// direction that lets a retarget through without the flag that admits it.
#[must_use]
pub fn classify(old: Option<&Value>, new: &Map<String, Value>) -> Change {
    let Some(old) = old else {
        return Change::Created;
    };
    let new_value = Value::Object(new.clone());
    if *old == new_value {
        return Change::Unchanged;
    }
    let Value::Object(old) = old else {
        // A declaration that is not even an object pointed nowhere the loader
        // could read, so replacing it moves the name. Never a relabel.
        return Change::Retargeted;
    };
    if coordinates(old) == coordinates(new) {
        Change::Relabelled
    } else {
        Change::Retargeted
    }
}

fn coordinates(entry: &Map<String, Value>) -> Map<String, Value> {
    entry
        .iter()
        .filter(|(key, _)| !LABELS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// One line of JSON for an entry: what the result and the refusal print, and
/// what the audit row carries. Compact, so it is one tab-separated field.
#[must_use]
pub fn render(entry: &Value) -> String {
    serde_json::to_string(entry).unwrap_or_else(|_| "?".to_owned())
}
