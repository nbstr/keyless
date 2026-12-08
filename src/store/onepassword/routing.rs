use std::collections::BTreeMap;

use super::environment::REFERENCE_SCHEME;
use crate::config::{Config, SecretRoute};

/// Why nothing can be looked up until a vault is named.
///
/// Said for an absent key and for `""` alike, because they are the same
/// config: neither names a vault, and an empty string is the one that looks
/// like an answer.
const NO_VAULT: &str = "`stores.onepassword.vault` names no vault, so this store does not know which vault to \
     read and will not guess one. Name the ONE vault this machine may read there — every \
     lookup, listing and health check is confined to it";

/// Where one name lives inside the pinned vault.
///
/// The vault is deliberately not a field: there is exactly one, it is the
/// store's, and an address that could carry its own would be an address that
/// could widen the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// The item's title, or its id. Matched exactly against the listing.
    pub item: String,
    /// The section the field sits in, for a custom field.
    pub section: Option<String>,
    /// The field whose value is the credential.
    pub field: String,
}

impl Address {
    /// The reference the vendor resolves, once the item's id is known.
    ///
    /// `op://<vault>/<id>/[<section>/]<field>`, in the vendor's documented
    /// form. The id rather than the title, so a lookup and `fields` agree on
    /// which item they mean even when two share a title.
    #[must_use]
    pub(super) fn reference(&self, vault: &str, id: &str) -> String {
        match &self.section {
            Some(section) => format!("{REFERENCE_SCHEME}{vault}/{id}/{section}/{}", self.field),
            None => format!("{REFERENCE_SCHEME}{vault}/{id}/{}", self.field),
        }
    }
}

/// Every declared name's coordinates, resolved against the store's defaults.
///
/// Shared by the session's constructor and the daemon's, so the two cannot
/// disagree about where a name points — and built once, so every refusal below
/// is decided before anything is spawned.
#[derive(Debug, Clone, Default)]
pub struct Routing {
    vault: Option<String>,
    default_field: Option<String>,
    routes: BTreeMap<String, Result<Address, String>>,
}

impl Routing {
    /// Read the session config.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let settings = &config.stores.onepassword;
        Self::new(
            &config.secrets,
            settings.vault.clone(),
            settings.field.clone(),
        )
    }

    /// Build from explicit parts, for a caller whose config is not a session's.
    #[must_use]
    pub fn new(
        secrets: &BTreeMap<String, SecretRoute>,
        vault: Option<String>,
        default_field: Option<String>,
    ) -> Self {
        // `""` is not a vault name, and it is the one spelling that walks past
        // every guard this store rests on: `vault()` hands it out as a pin, the
        // reference becomes `op:///<id>/<field>`, and `--vault=` is spawned at
        // the vendor. `item` and `field` below already filter it; the vault did
        // not, and it is the coordinate the other two are scoped by.
        //
        // Normalised HERE rather than in `vault()`, because `vault()` is not the
        // only reader: `read_route` compares a name's own `vault` against this
        // one, and against `Some("")` it would report a name as widening a pin
        // that is not a pin — naming an empty vault in the refusal.
        let vault = vault.filter(|vault| !vault.is_empty());
        let routes = secrets
            .iter()
            .map(|(name, route)| {
                (
                    name.clone(),
                    read_route(name, route, vault.as_deref(), default_field.as_deref()),
                )
            })
            .collect();
        Routing {
            vault,
            default_field,
            routes,
        }
    }

    /// The pinned vault, or the sentence saying there is none.
    ///
    /// Never empty: [`Routing::new`] normalises `""` to no vault at all, so
    /// every caller of this gets a name it can put in a reference or the
    /// refusal, and never a third thing that reads as a pin and is not one.
    ///
    /// # Errors
    ///
    /// [`NO_VAULT`], which names the config key and nothing else.
    pub fn vault(&self) -> Result<&str, String> {
        self.vault.as_deref().ok_or_else(|| NO_VAULT.to_owned())
    }

    /// Where `name` points, or why it points nowhere.
    ///
    /// An undeclared name is addressed by its own name as the title, in the
    /// pinned vault, at the store-wide field — and with no store-wide field it
    /// is refused, because a field is the one coordinate that must not be
    /// guessed.
    ///
    /// # Errors
    ///
    /// The sentence an operator needs, naming the field to add.
    pub fn address(&self, name: &str) -> Result<Address, String> {
        match self.routes.get(name) {
            Some(known) => known.clone(),
            None => read_route(
                name,
                &SecretRoute::default(),
                self.vault.as_deref(),
                self.default_field.as_deref(),
            ),
        }
    }
}

/// One config entry as an address, or precisely why it is not one.
///
/// Every refusal here spawns nothing and reads nothing.
fn read_route(
    name: &str,
    route: &SecretRoute,
    vault: Option<&str>,
    default_field: Option<&str>,
) -> Result<Address, String> {
    if route.reference.is_some() {
        return Err(
            "`reference` is the Proton form and this store does not read it: a 1Password item \
             is addressed by \"item\" — its title, or its id when two items share a title — \
             inside the vault `stores.onepassword.vault` names"
                .to_owned(),
        );
    }

    // The scoping rule, at the one place a config entry could reach around
    // it. A name may restate the pinned vault; it may not name another.
    if let (Some(pinned), Some(declared)) = (vault, route.vault.as_deref())
        && declared != pinned
    {
        return Err(format!(
            "`{name}` declares vault `{declared}`, and this store is pinned to `{pinned}`. A \
             name cannot widen the vault a store reads; drop its \"vault\", or pin the store \
             to the vault you meant"
        ));
    }

    let item = route
        .item
        .clone()
        .filter(|item| !item.is_empty())
        .unwrap_or_else(|| name.to_owned());

    let Some(field) = route
        .field
        .as_deref()
        .or(default_field)
        .filter(|field| !field.is_empty())
    else {
        return Err(format!(
            "`{name}` names no field. A 1Password item has several — `password` on a Login or \
             Password item, `credential` on an API Credential — and guessing one resolves the \
             name to the wrong field of the right item. Put \"field\" on \"{name}\" under \
             `secrets`, or set `stores.onepassword.field` when every item in the vault has \
             the same shape; `{} fields onepassword --item <TITLE>` lists the names",
            crate::NAME
        ));
    };

    // A `/` or `?` would move a boundary inside the reference this builds —
    // into a section, or into the vendor's query syntax — so the CLI would be
    // handed a different address than the one written down.
    for (label, value) in [
        ("field", Some(field)),
        ("section", route.section.as_deref()),
    ] {
        if let Some(value) = value
            && (value.contains('/') || value.contains('?'))
        {
            return Err(format!(
                "`{label}` may not contain `/` or `?`: `{value}` would address something else \
                 once it is written into an op:// reference. A field inside a section is \
                 declared with \"section\""
            ));
        }
    }

    Ok(Address {
        item,
        section: route.section.clone().filter(|section| !section.is_empty()),
        field: field.to_owned(),
    })
}
