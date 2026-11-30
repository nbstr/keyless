//! Which flags a store reads, and the entry a set of them describes.
//!
//! Pure: no file, no store, no clock.

use serde_json::{Map, Value};

/// The coordinate keys each store reads, and the ones it cannot do without.
///
/// A flag that is not on its store's list is refused rather than written. A
/// Proton entry carrying `env` would be stored, ignored by every lookup, and
/// read by the next person as if it meant something — and nothing would ever
/// say otherwise.
///
/// `reference` is on no list. It is the Proton id form, whose share id is
/// minted per session and which resolves a trashed item; a verb that offered it
/// would make the fragile form as short to type as the sound one.
struct Shape {
    store: &'static str,
    accepted: &'static [&'static str],
    required: &'static [&'static str],
}

const SHAPES: [Shape; 4] = [
    Shape {
        store: "keychain",
        accepted: &["service", "account"],
        required: &[],
    },
    Shape {
        store: "infisical",
        accepted: &["env", "path", "key"],
        // The vendor has no default environment and neither does `keyless`, so
        // a declaration without one could only ever resolve under a `--env`
        // nobody has typed yet. See `config::SecretRoute::env`.
        required: &["env"],
    },
    Shape {
        store: "proton",
        accepted: &["vault", "item", "field"],
        // A field is never guessed: a guessed field is a read, and a permanent
        // off-machine audit entry, sent to something nobody asked for.
        required: &["vault", "item", "field"],
    },
    Shape {
        store: "onepassword",
        accepted: &["vault", "item", "field", "section"],
        // The vault is pinned store-wide and the field may be too, so the item
        // is the one coordinate the store cannot supply for itself.
        required: &["item"],
    },
];

/// Why a set of flags does not describe a declaration.
#[derive(Debug, PartialEq, Eq)]
pub enum ShapeError {
    /// `--store` named something that is not one of the four backends.
    UnknownStore(String),
    /// A flag this store never reads.
    NotRead {
        /// The store named.
        store: String,
        /// The flag, without its dashes.
        key: &'static str,
        /// What the store does read.
        accepted: &'static [&'static str],
    },
    /// A coordinate this store cannot resolve without.
    Missing {
        /// The store named.
        store: String,
        /// The flag, without its dashes.
        key: &'static str,
    },
    /// A coordinate or label given as the empty string.
    Empty(&'static str),
}

impl std::fmt::Display for ShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShapeError::UnknownStore(store) => write!(
                f,
                "`{store}` is not a store a declaration can point at; use one of {}",
                SHAPES.map(|shape| shape.store).join(", ")
            ),
            ShapeError::NotRead {
                store,
                key,
                accepted,
            } => write!(
                f,
                "`--{key}` means nothing to the {store} store, so it would be written and then \
                 ignored by every lookup. {store} reads {}",
                accepted
                    .iter()
                    .map(|key| format!("--{key}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ShapeError::Missing { store, key } => write!(
                f,
                "a {store} declaration needs `--{key}`; {}",
                if *key == "field" {
                    "`keyless fields` lists the field names an item has, never a value"
                } else {
                    "it is never defaulted"
                }
            ),
            ShapeError::Empty(key) => write!(
                f,
                "`--{key}` is empty. Leave the flag off rather than passing an empty word"
            ),
        }
    }
}

/// The entry these flags describe, keys in a fixed order: `store`, then the
/// coordinates, then the labels.
///
/// `given` is every coordinate flag as `(key, value)`, absent ones included, so
/// a flag this store does not read is refused even when the caller meant well.
/// `labels` are [`super::change::LABELS`] as typed; `None` means "not given", which
/// [`super::change::carry_labels`] reads as "keep what was there".
///
/// # Errors
///
/// [`ShapeError`] naming the one flag that is wrong.
pub fn entry(
    store: &str,
    given: &[(&'static str, Option<&str>)],
    labels: &[(&'static str, Option<&str>)],
) -> Result<Map<String, Value>, ShapeError> {
    let shape = SHAPES
        .iter()
        .find(|shape| shape.store == store)
        .ok_or_else(|| ShapeError::UnknownStore(store.to_owned()))?;

    let mut entry = Map::new();
    entry.insert("store".to_owned(), Value::String(store.to_owned()));

    for (key, value) in given {
        let Some(value) = value else { continue };
        if !shape.accepted.contains(key) {
            return Err(ShapeError::NotRead {
                store: store.to_owned(),
                key,
                accepted: shape.accepted,
            });
        }
        if value.is_empty() {
            return Err(ShapeError::Empty(key));
        }
        entry.insert((*key).to_owned(), Value::String((*value).to_owned()));
    }
    for key in shape.required {
        if !entry.contains_key(*key) {
            return Err(ShapeError::Missing {
                store: store.to_owned(),
                key,
            });
        }
    }
    for (key, value) in labels {
        // An empty label is how a label is REMOVED, so it is carried as an
        // explicit null and dropped by `carry_labels`. Only a coordinate's empty
        // string is refused.
        match value {
            Some("") => {
                entry.insert((*key).to_owned(), Value::Null);
            }
            Some(value) => {
                entry.insert((*key).to_owned(), Value::String((*value).to_owned()));
            }
            None => {}
        }
    }
    Ok(entry)
}
