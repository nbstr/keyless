//! `items` and `fields` over the socket: names and states, scoped to what this
//! daemon serves, and never a value or a length.
//!
//! Naming one item is a lookup, not an enumeration — the REFUSED message a
//! bare item name earns already discloses the same list.

use crate::ipc::protocol::Reply;
use crate::store::address::{AddressRow, FieldState, Listing, is_field_bearing, matches_prefix};
use crate::store::catalogue::naming::{FIELD_JOIN, normalise};
use crate::store::catalogue::{Entry, Rebuilt};

use super::Connection;
use crate::daemon::resolver::Outcome;

impl Connection {
    pub(super) fn items(&self, prefix: &str) -> Reply {
        if self.rebuilder.ensure_index(self.rebuild_within) == Rebuilt::Silent
            && self.catalogue.indexed_at().is_none()
        {
            return Reply::Failed(
                "the store gave no verdict on the index this listing needs, so it would read as \
                 an empty vault; try again"
                    .to_owned(),
            );
        }
        let mut rows = self.catalogue.item_rows(prefix);
        for (name, entry) in self.catalogue.declared() {
            if !matches_prefix(name, prefix) {
                continue;
            }
            match pinned_item(name, entry) {
                Some(item) => rows.push(AddressRow::item(item, &entry.store)),
                None => rows.push(AddressRow::flat(name, &entry.store, self.state_of(name))),
            }
        }
        self.listed(rows, prefix)
    }

    pub(super) fn fields(&self, name: &str) -> Reply {
        let _ = self.rebuilder.ensure_index(self.rebuild_within);
        let declared: Vec<(&String, &Entry)> = self.catalogue.declared().collect();
        if let Some((pinned, entry)) = declared
            .iter()
            .find(|(pinned, entry)| pinned.as_str() == name && pinned_item(pinned, entry).is_none())
        {
            let row = AddressRow::flat(pinned, &entry.store, self.state_of(pinned));
            return Reply::Rows(Listing {
                rows: vec![row],
                nearest: Vec::new(),
            });
        }

        let mut rows = Vec::new();
        if let Some(item) = self.catalogue.invert(name) {
            self.rebuilder.refresh_view(&item, self.rebuild_within);
            rows = self.catalogue.field_rows(&item).unwrap_or_default();
        }
        let item = rows
            .first()
            .map(|row| row.item.clone())
            .or_else(|| {
                declared
                    .iter()
                    .find(|(pinned, _)| pinned.as_str() == name)
                    .and_then(|(pinned, entry)| pinned_item(pinned, entry))
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| normalise(name));

        for (pinned, entry) in &declared {
            if pinned_item(pinned, entry) != Some(item.as_str()) {
                continue;
            }
            let field = &pinned[item.len() + FIELD_JOIN.len()..];
            rows.retain(|row| row.address.as_deref() != Some(pinned.as_str()));
            rows.push(AddressRow::field(
                &item,
                field,
                &entry.store,
                self.state_of(pinned),
            ));
        }
        self.listed(rows, name)
    }

    fn listed(&self, rows: Vec<AddressRow>, asked: &str) -> Reply {
        let nearest = if rows.is_empty() {
            self.catalogue.nearest_names(asked)
        } else {
            Vec::new()
        };
        Reply::Rows(Listing { rows, nearest }.settled())
    }

    /// Whether a declared name holds anything, by resolving it the way a
    /// request would. The value is dropped here; only the state leaves.
    fn state_of(&self, name: &str) -> FieldState {
        match self.resolver.resolve(name).outcome {
            Outcome::Found(secret) if secret.expose().is_empty() => FieldState::Empty,
            Outcome::Found(_) => FieldState::Filled,
            Outcome::Absent => FieldState::Empty,
            Outcome::Failed { .. } => FieldState::Unknown,
        }
    }
}

/// The item a declared pin belongs to, when its store's items carry fields.
fn pinned_item<'a>(name: &'a str, entry: &Entry) -> Option<&'a str> {
    let bearing =
        is_field_bearing(&entry.store) || (entry.store.is_empty() && entry.route.field.is_some());
    if !bearing {
        return None;
    }
    name.rsplit_once(FIELD_JOIN).map(|(item, _)| item)
}
