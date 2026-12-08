use std::fmt;

use crate::store::discover::{FieldKind, FieldSummary};
use crate::store::proton::scrub;

/// The vendor's rendering of ONE item, which **contains that item's values**.
///
/// The same radioactive shape as the Proton adapter's, for the same reason:
/// the only vendor verb that reveals an item's field labels is `item get`, and
/// `--format json` prints every field's value beside its label. So the values
/// enter this process, and everything from here on is about what happens
/// before the first byte of output. No `Display`, a `Debug` that redacts, a
/// `Drop` that zeroizes every string in the tree, and one accessor that reads
/// labels and types and never a value.
pub(super) struct ItemView(serde_json::Value);

impl ItemView {
    /// Parse the vendor's JSON without ever quoting it.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, String> {
        serde_json::from_slice::<serde_json::Value>(bytes)
            .map(ItemView)
            .map_err(|error| {
                format!(
                    "`item get` did not return JSON this build understands (at line {}, \
                     column {})",
                    error.line(),
                    error.column()
                )
            })
    }

    /// Every labelled field on the item: its label, whether it is one of the
    /// category's own, the vendor's type word, and where it sits.
    ///
    /// **Documented shape:** `fields[]`, each with `label`, `type`, an optional
    /// `purpose` on the category's built-in fields, an optional `section`
    /// object with its own `label`, and `value`. Only the first four are read.
    /// A field with no label is skipped: there is nothing a config entry
    /// could name it by.
    pub(super) fn field_names(&self) -> Vec<FieldSummary> {
        let Some(fields) = self.0.get("fields").and_then(serde_json::Value::as_array) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for (index, field) in fields.iter().enumerate() {
            let Some(label) = field.get("label").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if label.is_empty() {
                continue;
            }
            let section = field
                .get("section")
                .and_then(|section| section.get("label"))
                .and_then(serde_json::Value::as_str)
                .filter(|label| !label.is_empty());
            found.push(FieldSummary {
                name: label.to_owned(),
                kind: if field.get("purpose").is_some() {
                    FieldKind::Builtin
                } else {
                    FieldKind::Custom
                },
                value_type: field
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                // The section is a coordinate a config entry has to state, so
                // it is printed where somebody writing one will see it.
                path: match section {
                    Some(section) => format!("fields[{index}] in section \"{section}\""),
                    None => format!("fields[{index}]"),
                },
                filled: field
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| !value.is_empty()),
            });
        }
        found
    }
}

impl fmt::Debug for ItemView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ItemView(<redacted>)")
    }
}

impl Drop for ItemView {
    fn drop(&mut self) {
        scrub(&mut self.0);
    }
}
