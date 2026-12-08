//! What `items` and `fields` read out of a catalogue: item names, each item's
//! addresses, and the state of each. Names and states only — see boundary 2
//! in the module docs.

use std::collections::BTreeSet;

use super::mintings::{Mintings, mintings};
use super::naming::{FIELD_JOIN, spelling};
use super::{Catalogue, Entry, ItemKey, VIEW_LIFETIME};
use crate::store::address::{AddressRow, FieldState, matches_prefix};

impl Catalogue {
    /// Whether `name` is an item's own name, which no store serves.
    #[must_use]
    pub fn is_item(&self, name: &str) -> bool {
        let spelt = spelling(name);
        self.inner()
            .index
            .titles
            .values()
            .any(|title| title.bare == spelt.as_ref())
    }

    /// Whether two or more items mint the item name `name` falls under.
    ///
    /// An address of one of them must not be served: which item it reads would
    /// be whichever view happened to be fetched.
    ///
    /// Free when no two items share a name, which is the common case: the
    /// inversion is paid only when the snapshot holds a shared one.
    #[must_use]
    pub fn item_is_shared(&self, name: &str) -> bool {
        if self.inner().index.shared.is_empty() {
            return false;
        }
        let Some(item) = self.invert(name) else {
            return false;
        };
        let inner = self.inner();
        inner
            .index
            .titles
            .get(&item)
            .is_some_and(|title| inner.index.shared.contains(&title.bare))
    }

    /// The field names of one item that all mint `name`, when more than one
    /// does. Read from the item's last view, however old.
    #[must_use]
    pub fn collision(&self, name: &str) -> Option<Vec<String>> {
        let item = self.invert(name)?;
        let spelt = spelling(name);
        self.inner()
            .views
            .get(&item)?
            .collided
            .get(spelt.as_ref())
            .cloned()
    }

    /// One row per derived item whose name falls under `prefix`.
    #[must_use]
    pub fn item_rows(&self, prefix: &str) -> Vec<AddressRow> {
        let inner = self.inner();
        let mut seen = BTreeSet::new();
        inner
            .index
            .titles
            .iter()
            .filter(|(_, title)| matches_prefix(&title.bare, prefix))
            .filter(|(key, title)| seen.insert((key.store.clone(), title.bare.clone())))
            .map(|(key, title)| AddressRow::item(&title.bare, &key.store))
            .collect()
    }

    /// Every address one item mints, with its state.
    ///
    /// From the item's last field view: `fresh` says whether it is inside
    /// [`VIEW_LIFETIME`]; outside it every state is `unknown`, because the
    /// store could not be asked again. `None` when no view was ever fetched.
    #[must_use]
    pub fn field_rows(&self, item: &ItemKey) -> Option<Vec<AddressRow>> {
        let bare = self.inner().index.titles.get(item)?.bare.clone();
        let shared = self.item_is_shared(&bare);
        let inner = self.inner();
        let view = inner.views.get(item)?;
        let fresh = view.at.elapsed() < VIEW_LIFETIME;
        let mut rows = Vec::new();
        for address in view.collided.keys() {
            rows.push(row(&bare, address, &item.store, FieldState::Collision));
        }
        for address in view.minted.keys() {
            let state = if shared || !matches!(mintings(&inner, address), Mintings::Sole(_)) {
                FieldState::Collision
            } else if !fresh {
                FieldState::Unknown
            } else if view.filled.get(address).copied().unwrap_or(false) {
                FieldState::Filled
            } else {
                FieldState::Empty
            };
            rows.push(row(&bare, address, &item.store, state));
        }
        Some(rows)
    }

    /// The operator's own declarations, name and route.
    pub fn declared(&self) -> impl Iterator<Item = (&String, &Entry)> {
        self.declared.iter()
    }

    /// Item names and declared names closest to `name`, for a listing that
    /// matched nothing.
    #[must_use]
    pub fn nearest_names(&self, name: &str) -> Vec<String> {
        let mut candidates: BTreeSet<String> = self.declared.keys().cloned().collect();
        candidates.extend(
            self.inner()
                .index
                .titles
                .values()
                .map(|title| title.bare.clone()),
        );
        super::lookup::nearest_to(&spelling(name), &candidates)
    }
}

fn row(bare: &str, address: &str, store: &str, state: FieldState) -> AddressRow {
    let field = address
        .strip_prefix(bare)
        .and_then(|rest| rest.strip_prefix(FIELD_JOIN))
        .unwrap_or(address);
    AddressRow::field(bare, field, store, state)
}
