//! Addresses: the one grammar `run` binds, and what `items` and `fields` list.
//!
//! An address is a name that denotes exactly one value. For a store whose
//! items carry fields (Proton, 1Password) it is `ITEM__FIELD`; for a flat
//! store (keychain, file, Infisical) the name already is the address. An item
//! name alone is not one: `run` refuses it and lists the item's addresses.
//!
//! Every row here is names and a state. No value, no length, no vault and no
//! title crosses: the item and field columns are minted spellings, the same
//! ones a REFUSED message already discloses.

use std::io::{self, Write};

use serde::{Deserialize, Serialize};

use std::collections::BTreeMap;

use crate::error::StoreError;
use crate::store::catalogue::naming::{FIELD_JOIN, mint_bare, normalise};
use crate::store::catalogue::nearest_to;
use crate::store::discover::{Discover, FieldSummary, ItemSummary};

/// Stores whose items carry fields, so a name there must be `ITEM__FIELD`.
pub const FIELD_BEARING: &[&str] = &["proton", "onepassword"];

/// What `retry:` lines put where the caller picks a field.
pub const FIELD_PLACEHOLDER: &str = "<FIELD>";

/// Whether one address currently holds anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldState {
    /// The store holds a non-empty value there.
    Filled,
    /// Nothing is there to bind: the field is unfilled, or the store holds
    /// no value under that name.
    Empty,
    /// The store cannot answer right now.
    Unknown,
    /// Two fields mint this address, so nothing is served under it.
    Collision,
}

impl FieldState {
    /// The word printed in the table.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            FieldState::Filled => "filled",
            FieldState::Empty => "empty",
            FieldState::Unknown => "unknown",
            FieldState::Collision => "collision",
        }
    }
}

/// One line of `items` or `fields`.
///
/// An item row has no address and no state: it is not bindable, and its
/// `fields` listing is where its addresses are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRow {
    /// The bindable name, or `None` on an item row.
    pub address: Option<String>,
    /// The item's minted name; on a flat store, the address itself.
    pub item: String,
    /// The field's minted spelling, or `None` on an item row and a flat store.
    pub field: Option<String>,
    /// Which store answers it.
    pub store: String,
    /// Whether it holds anything, or `None` on an item row.
    pub state: Option<FieldState>,
}

impl AddressRow {
    /// A field-bearing item, pointing at its `fields` listing.
    #[must_use]
    pub fn item(item: &str, store: &str) -> Self {
        AddressRow {
            address: None,
            item: item.to_owned(),
            field: None,
            store: store.to_owned(),
            state: None,
        }
    }

    /// One field of one item.
    #[must_use]
    pub fn field(item: &str, field: &str, store: &str, state: FieldState) -> Self {
        AddressRow {
            address: Some(join(item, field)),
            item: item.to_owned(),
            field: Some(field.to_owned()),
            store: store.to_owned(),
            state: Some(state),
        }
    }

    /// A name on a flat store, which is its own address.
    #[must_use]
    pub fn flat(name: &str, store: &str, state: FieldState) -> Self {
        AddressRow {
            address: Some(name.to_owned()),
            item: name.to_owned(),
            field: None,
            store: store.to_owned(),
            state: Some(state),
        }
    }
}

/// What `items` or `fields` came to: the rows, or the nearest names when
/// nothing matched.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// Matching rows, sorted by address then item.
    pub rows: Vec<AddressRow>,
    /// The closest item or address names, offered only when `rows` is empty.
    pub nearest: Vec<String>,
}

impl Listing {
    /// Sort the rows and drop repeats, so two sources naming one item list it
    /// once.
    #[must_use]
    pub fn settled(mut self) -> Self {
        self.rows
            .sort_by(|left, right| (&left.item, &left.address).cmp(&(&right.item, &right.address)));
        self.rows.dedup();
        self
    }

    /// The item every field row belongs to, when the listing is one item's.
    #[must_use]
    pub fn sole_item(&self) -> Option<&str> {
        let mut items = self
            .rows
            .iter()
            .filter(|row| row.field.is_some())
            .map(|row| row.item.as_str());
        let first = items.next()?;
        items.all(|item| item == first).then_some(first)
    }
}

/// Whether a store's names must carry a field.
#[must_use]
pub fn is_field_bearing(store: &str) -> bool {
    FIELD_BEARING.contains(&store)
}

/// An item name and a field spelling, joined into one address.
#[must_use]
pub fn join(item: &str, field: &str) -> String {
    format!("{item}{FIELD_JOIN}{field}")
}

/// The address a bare pin on a field-bearing store is renamed to.
#[must_use]
pub fn renamed(name: &str, field: &str) -> String {
    join(name, &normalise(field))
}

/// Whether `name` falls under `prefix`, the way `items PREFIX` reads it:
/// case-insensitive, with every non-alphanumeric read as `_`, so a store title
/// and the name it mints match alike.
#[must_use]
pub fn matches_prefix(name: &str, prefix: &str) -> bool {
    normalise(name).starts_with(&normalise(prefix))
}

/// The line that tells a refused caller exactly what to type next.
#[must_use]
pub fn retry_line(variable: Option<&str>, item: &str) -> String {
    let address = join(item, FIELD_PLACEHOLDER);
    match variable {
        Some(variable) => format!("retry: -s {variable}={address}"),
        None => format!("retry: -s {address}"),
    }
}

/// The table a person reads: one row per line, columns aligned.
///
/// # Errors
///
/// Fails only when `out` cannot be written.
pub fn write_table(rows: &[AddressRow], out: &mut dyn Write) -> io::Result<()> {
    let width = rows.iter().map(|row| label(row).len()).max().unwrap_or(0);
    for row in rows {
        writeln!(out, "{:<width$}  {}", label(row), describe(row))?;
    }
    Ok(())
}

/// The same rows, as the JSON an agent reads.
///
/// # Errors
///
/// Fails only when `out` cannot be written.
pub fn write_json(rows: &[AddressRow], out: &mut dyn Write) -> io::Result<()> {
    serde_json::to_writer(&mut *out, rows).map_err(io::Error::other)?;
    writeln!(out)
}

fn label(row: &AddressRow) -> &str {
    row.address.as_deref().unwrap_or(&row.item)
}

fn describe(row: &AddressRow) -> String {
    match (row.state, &row.field) {
        (None, _) => format!("item     → {} fields {}", crate::NAME, row.item),
        (Some(state), Some(_)) => state.as_str().to_owned(),
        (Some(state), None) => format!("address  {}  ({})", state.as_str(), row.store),
    }
}

/// One item's addresses, read straight from a store that can enumerate —
/// what `fields` and a refused local run show without a daemon.
///
/// The item is whichever live title `name` falls under, by the longest item
/// name that prefixes it. Two titles minting that one item name make every
/// address a `collision`: which item it reads would be a guess.
///
/// # Errors
///
/// [`StoreError`] when the store cannot list its items or the item's fields.
pub fn from_store(
    discover: &dyn Discover,
    vault: Option<&str>,
    name: &str,
) -> Result<Listing, StoreError> {
    let wanted = normalise(name);
    let items = discover.items(vault)?;
    let mut best: Option<(&ItemSummary, String)> = None;
    let mut shared = false;
    for item in items.iter().filter(|item| item.is_active()) {
        let Some(bare) = mint_bare(&item.title) else {
            continue;
        };
        let under = wanted == bare
            || wanted
                .strip_prefix(bare.as_str())
                .is_some_and(|rest| rest.starts_with(FIELD_JOIN));
        if !under {
            continue;
        }
        match &best {
            Some((_, held)) if held.len() > bare.len() => {}
            Some((_, held)) if *held == bare => shared = true,
            _ => {
                shared = false;
                best = Some((item, bare));
            }
        }
    }
    let Some((item, bare)) = best else {
        return Ok(Listing {
            rows: Vec::new(),
            nearest: nearest_to(
                &wanted,
                &items
                    .iter()
                    .filter_map(|item| mint_bare(&item.title))
                    .collect(),
            ),
        });
    };

    let fields = discover.fields(
        (!item.vault.is_empty()).then_some(item.vault.as_str()),
        &item.title,
    )?;
    let mut spellings: BTreeMap<String, Vec<&FieldSummary>> = BTreeMap::new();
    for field in &fields {
        let spelt = normalise(&field.name);
        if !spelt.is_empty() {
            spellings.entry(spelt).or_default().push(field);
        }
    }
    let rows = spellings
        .into_iter()
        .map(|(field, minting)| {
            let state = match minting.as_slice() {
                _ if shared => FieldState::Collision,
                [only] if only.filled => FieldState::Filled,
                [_] => FieldState::Empty,
                _ => FieldState::Collision,
            };
            AddressRow::field(&bare, &field, discover.id(), state)
        })
        .collect();
    Ok(Listing {
        rows,
        nearest: Vec::new(),
    }
    .settled())
}

#[cfg(test)]
mod tests {
    use super::{AddressRow, FieldState, matches_prefix, retry_line, write_json, write_table};

    #[test]
    fn a_store_title_and_its_minted_name_match_one_prefix() {
        for prefix in ["acme-hosting", "ACME_HOSTING", "Acme Hosting", "acme"] {
            assert!(matches_prefix("ACME_HOSTING", prefix), "{prefix}");
        }
        assert!(!matches_prefix("ACME_HOSTING", "acme-hostings"));
    }

    #[test]
    fn the_retry_line_keeps_the_callers_variable() {
        assert_eq!(
            retry_line(Some("TOKEN"), "ACME_HOSTING"),
            "retry: -s TOKEN=ACME_HOSTING__<FIELD>"
        );
        assert_eq!(
            retry_line(None, "ACME_HOSTING"),
            "retry: -s ACME_HOSTING__<FIELD>"
        );
    }

    #[test]
    fn the_json_carries_the_five_keys_of_the_contract() {
        let mut out = Vec::new();
        write_json(
            &[AddressRow::field(
                "DECOY",
                "DECOY_TOKEN",
                "proton",
                FieldState::Filled,
            )],
            &mut out,
        )
        .expect("a Vec takes writes");
        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("JSON");
        assert_eq!(
            parsed,
            serde_json::json!([{
                "address": "DECOY__DECOY_TOKEN",
                "item": "DECOY",
                "field": "DECOY_TOKEN",
                "store": "proton",
                "state": "filled"
            }])
        );
    }

    #[test]
    fn the_table_points_an_item_at_its_fields() {
        let mut out = Vec::new();
        write_table(
            &[
                AddressRow::item("ACME_HOSTING", "proton"),
                AddressRow::flat("GITHUB_TOKEN", "keychain", FieldState::Filled),
            ],
            &mut out,
        )
        .expect("a Vec takes writes");
        let table = String::from_utf8(out).expect("UTF-8");
        assert!(table.contains("fields ACME_HOSTING"), "{table}");
        assert!(table.contains("filled  (keychain)"), "{table}");
    }
}
