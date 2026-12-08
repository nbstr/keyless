use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

/// One record of `op item list --format json`.
///
/// Only the keys this adapter acts on are named, so a key the vendor adds
/// later cannot fail the parse and content this adapter did not ask for is
/// never held. Every one of them is a coordinate.
///
/// **Documented, not measured** — see the module header. `state` is present
/// only on an archived item (`"ARCHIVED"`), which is why it is optional and
/// why [`ItemRecord::is_active`] is an allowlist on its absence.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ItemRecord {
    pub(crate) id: String,
    pub(crate) title: String,
    /// The vendor's category word. `Option` so a `null` cannot fail the parse.
    #[serde(default)]
    pub(crate) category: Option<String>,
    /// Present only on an archived item. `Option` for the same reason, and
    /// because absent and `null` must both read as live.
    #[serde(default)]
    pub(crate) state: Option<String>,
}

impl ItemRecord {
    /// Whether this item is live, as an allowlist rather than a denylist.
    ///
    /// An item with any state at all — `ARCHIVED`, or a word a later CLI adds
    /// — is not resolvable. Archived is the documented case: the vendor still
    /// resolves a reference to one, and this listing is the only thing standing
    /// between a put-away credential and a child's environment.
    pub(crate) fn is_active(&self) -> bool {
        self.state.as_deref().is_none_or(str::is_empty)
    }

    /// The word `items` prints for this item's state.
    pub(super) fn state_word(&self) -> String {
        match self.state.as_deref() {
            Some(state) if !state.is_empty() => state.to_owned(),
            _ => "Active".to_owned(),
        }
    }
}

/// Which item a config entry's `item` named, in the four shapes a caller has
/// to be told apart.
pub(crate) enum Matched<'a> {
    /// Exactly one live item carries the title or id.
    One(&'a ItemRecord),
    /// Nothing does.
    None,
    /// Only archived items do. Never silently promoted to `One`.
    OnlyArchived,
    /// Several live items do. Refused, never ranked.
    Several(Vec<&'a ItemRecord>),
}

/// Find the one live item `wanted` names, by title or by id, or say which of
/// the other three it is.
///
/// Exact and case-sensitive, so a looser match cannot be a second way to
/// reach an item nobody named. Shared by the resolver and by `fields`, so the
/// two cannot disagree about which item a title means.
pub(crate) fn match_item<'a>(items: &'a [ItemRecord], wanted: &str) -> Matched<'a> {
    let (live, put_away): (Vec<&ItemRecord>, Vec<&ItemRecord>) = items
        .iter()
        .filter(|record| record.title == wanted || record.id == wanted)
        .partition(|record| record.is_active());

    match live.as_slice() {
        [only] => Matched::One(only),
        [] if put_away.is_empty() => Matched::None,
        [] => Matched::OnlyArchived,
        _ => Matched::Several(live),
    }
}

/// One vault's items, and when they were fetched.
pub(super) struct Listed {
    pub(super) items: Arc<Vec<ItemRecord>>,
    pub(super) at: Instant,
}
