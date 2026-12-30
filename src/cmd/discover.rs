//! `keyless items` and `keyless fields` — what can be bound, and in what state.
//!
//! Three steps, and an agent needs all three: `items` finds the item,
//! `fields ITEM` lists its addresses with their states, and
//! `run -s VAR=ADDRESS` binds exactly one. Neither verb prints a value, nor a
//! value's length — a length is information about a secret, the rule
//! `doctor --probe` already follows. The one bit a state carries, filled or
//! empty, is the bit that stops an agent asking for a new credential while the
//! one it wanted sits in the next field.
//!
//! Under the daemon both verbs ask it, scoped to what it serves. Without one
//! they ask the local stores that can enumerate and the names the config
//! declares.

use std::io::{self, Write};

use crate::config::Config;
use crate::error::StoreError;
use crate::shown::{reads_like_a_name, shown};
use crate::store::address::{self, AddressRow, FieldState, Listing, matches_prefix};
use crate::store::catalogue::naming::{mint_bare, normalise};
use crate::store::catalogue::nearest_to;
use crate::store::daemon::DaemonStore;
use crate::store::discover::discoverer;
use crate::store::proton::Reason;
use crate::store::{self, Invocation, Registry, Resolution};

/// Stores whose items carry fields and can be enumerated locally.
const ENUMERABLE: &[&str] = &["proton", "onepassword"];

/// A flat store that can list its keys: each key is already an address.
const LISTS_KEYS: &str = "infisical";

/// What `items` is asked to list.
#[derive(Debug, Clone, Copy, Default)]
pub struct Scope<'a> {
    /// Only names starting with this; empty for everything.
    pub prefix: &'a str,
    /// Only this store. Without a daemon only.
    pub store: Option<&'a str>,
    /// Only this vault or Infisical coordinate.
    pub vault: Option<&'a str>,
}

/// How the rows are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Aligned columns, for a person.
    Table,
    /// `[{address, item, field, store, state}]`, the agent's contract.
    Json,
}

/// List the items and addresses under `prefix`, or everything without one.
///
/// Exit 0 with rows, 1 when nothing matched (the nearest names go to
/// `notes`) or when no store could answer.
///
/// # Errors
///
/// Fails only when `out` or `notes` cannot be written.
pub fn items(
    config: &Config,
    scope: &Scope<'_>,
    format: Format,
    out: &mut dyn Write,
    notes: &mut dyn Write,
) -> io::Result<i32> {
    if config.stores.daemon.enabled {
        if scope.store.is_some() || scope.vault.is_some() {
            writeln!(
                notes,
                "{}: the daemon lists exactly what it serves, so it ignores --store and --vault",
                crate::NAME
            )?;
        }
        let listed = daemon(config).items(scope.prefix);
        return finish(listed, "item or address", scope.prefix, format, out, notes);
    }
    let listed = local_items(config, scope, notes)?;
    finish(listed, "item or address", scope.prefix, format, out, notes)
}

/// List one item's addresses with their states.
///
/// Exit 0 with rows, 1 when no item or address answers to `item`.
///
/// # Errors
///
/// Fails only when `out` or `notes` cannot be written.
pub fn fields(
    config: &Config,
    item: &str,
    format: Format,
    out: &mut dyn Write,
    notes: &mut dyn Write,
) -> io::Result<i32> {
    let listed = if config.stores.daemon.enabled {
        daemon(config).fields(item)
    } else {
        local_fields(config, item)
    };
    finish(listed, "item", item, format, out, notes)
}

fn daemon(config: &Config) -> DaemonStore {
    DaemonStore::new(
        config.stores.daemon.socket_path(),
        config.stores.daemon.timeout(),
    )
}

fn finish(
    listed: Result<Listing, StoreError>,
    what: &str,
    asked: &str,
    format: Format,
    out: &mut dyn Write,
    notes: &mut dyn Write,
) -> io::Result<i32> {
    let listing = match listed {
        Ok(listing) => listing,
        Err(error) => {
            writeln!(notes, "{}: {error}", crate::NAME)?;
            return Ok(1);
        }
    };
    if listing.rows.is_empty() {
        // The nearest names begin as the text does, so they go when it does.
        let nearest = if listing.nearest.is_empty() || !reads_like_a_name(asked) {
            String::new()
        } else {
            format!("; nearest: {}", listing.nearest.join(", "))
        };
        writeln!(
            notes,
            "{}: no {what} matches `{}`{nearest}",
            crate::NAME,
            shown(asked)
        )?;
        if format == Format::Json {
            address::write_json(&[], out)?;
        }
        return Ok(1);
    }
    match format {
        Format::Table => address::write_table(&listing.rows, out)?,
        Format::Json => address::write_json(&listing.rows, out)?,
    }
    Ok(0)
}

fn local_items(
    config: &Config,
    scope: &Scope<'_>,
    notes: &mut dyn Write,
) -> io::Result<Result<Listing, StoreError>> {
    let stores = match scope.store {
        Some(store) => vec![store],
        None => {
            let mut stores = enumerable(config);
            if store::enabled_stores(config).contains(&LISTS_KEYS) {
                stores.push(LISTS_KEYS);
            }
            stores
        }
    };
    let mut rows = Vec::new();
    let mut nearest = Vec::new();
    let mut failed = None;
    for store in stores {
        let listed = discoverer(config, store, &Reason::for_verb("items"))
            .and_then(|discover| discover.items(scope.vault));
        let items = match listed {
            Ok(items) => items,
            Err(error) if scope.store.is_some() => return Ok(Err(error)),
            Err(error) => {
                writeln!(notes, "{}: {error}", crate::NAME)?;
                failed = Some(error);
                continue;
            }
        };
        for item in items.iter().filter(|item| item.is_active()) {
            let (name, row) = if store == LISTS_KEYS {
                let row = AddressRow::flat(&item.title, store, FieldState::Unknown);
                (item.title.clone(), row)
            } else {
                let Some(bare) = mint_bare(&item.title) else {
                    continue;
                };
                let row = AddressRow::item(&bare, store);
                (bare, row)
            };
            if matches_prefix(&name, scope.prefix) {
                rows.push(row);
            } else {
                nearest.push(name);
            }
        }
    }
    if scope.store.is_none() {
        let registry = registry(config);
        for name in config.secrets.keys() {
            if matches_prefix(name, scope.prefix) {
                rows.push(declared_row(config, &registry, name));
            } else {
                nearest.push(name.clone());
            }
        }
    }
    if rows.is_empty()
        && let Some(error) = failed
    {
        return Ok(Err(error));
    }
    let nearest = if rows.is_empty() {
        closest(scope.prefix, nearest)
    } else {
        Vec::new()
    };
    Ok(Ok(Listing { rows, nearest }.settled()))
}

fn local_fields(config: &Config, item: &str) -> Result<Listing, StoreError> {
    if config.secrets.contains_key(item) {
        let registry = registry(config);
        return Ok(Listing {
            rows: vec![declared_row(config, &registry, item)],
            nearest: Vec::new(),
        });
    }
    let mut nearest = Vec::new();
    for store in enumerable(config) {
        let discover = discoverer(config, store, &Reason::for_verb("fields"))?;
        let listing = address::from_store(discover.as_ref(), None, item)?;
        if !listing.rows.is_empty() {
            return Ok(listing);
        }
        nearest.extend(listing.nearest);
    }
    nearest.extend(config.secrets.keys().cloned());
    Ok(Listing {
        rows: Vec::new(),
        nearest: closest(item, nearest),
    })
}

fn enumerable(config: &Config) -> Vec<&'static str> {
    store::enabled_stores(config)
        .into_iter()
        .filter(|store| ENUMERABLE.contains(store))
        .collect()
}

fn registry(config: &Config) -> Registry {
    store::build(config, &Invocation::for_verb("items")).registry
}

/// A declared name is an address on whatever store it routes to.
fn declared_row(config: &Config, registry: &Registry, name: &str) -> AddressRow {
    let store = store::choose_store(config, Some(name), None).unwrap_or_else(|_| "-".to_owned());
    AddressRow::flat(name, &store, state(registry, name))
}

/// Whether a name holds anything, by resolving it. The value is dropped here.
fn state(registry: &Registry, name: &str) -> FieldState {
    match registry.resolve(name) {
        Resolution::Found { secret, .. } if secret.expose().is_empty() => FieldState::Empty,
        Resolution::Found { .. } => FieldState::Filled,
        Resolution::NotFound { .. } => FieldState::Empty,
        _ => FieldState::Unknown,
    }
}

fn closest(asked: &str, names: Vec<String>) -> Vec<String> {
    nearest_to(&normalise(asked), &names.into_iter().collect())
}
