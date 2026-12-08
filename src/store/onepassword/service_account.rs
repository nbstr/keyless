use std::collections::BTreeMap;

use super::STORE_ID;
use super::environment::FORWARDED_PREFIX;
#[cfg(doc)]
use super::environment::SERVICE_ACCOUNT_TOKEN;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::Store;

/// The vendor's own login, for a caller that carries none.
///
/// A session spawns `op` and inherits its login — the desktop app's
/// integration, or an `OP_SESSION_*` a plain `op signin` exported. A daemon
/// has neither: no app, no terminal, no keyring it unlocked. It is handed a
/// **service account** instead, which the vendor mints with access to named
/// vaults only and which `op` reads from [`SERVICE_ACCOUNT_TOKEN`] in its
/// environment.
///
/// Where that token must NOT come from is written at length beside the
/// Infisical adapter's [`crate::store::infisical::VendorCredentials`] and is the
/// same here: not the world-readable launchd plist, not `keylessd.json`. It
/// comes from a [`Store`] the daemon reads under its own uid — a mode-`0600`
/// file — and this type names the entry and never holds the value. Read per
/// lookup, dropped with the [`Secret`] that carried it, so a rotated token
/// takes effect without a restart and nothing keeps a plaintext copy between
/// calls.
///
/// Unlike an Infisical access token, a service-account token does not expire
/// unless it was minted with an expiry, and there is no exchange to perform:
/// it is handed to the vendor as it is.
pub struct ServiceAccount {
    source: Box<dyn Store>,
    names: BTreeMap<String, String>,
}

impl ServiceAccount {
    /// Read the values for `names` — vendor variable to entry name — out of
    /// `source`.
    #[must_use]
    pub fn new(source: Box<dyn Store>, names: BTreeMap<String, String>) -> Self {
        ServiceAccount { source, names }
    }

    /// The named variables this adapter will not set.
    ///
    /// Only `OP_*` is accepted, for the reason the Infisical adapter gives:
    /// without that bound the field is a "set any variable on a child process,
    /// as the daemon's uid" primitive, and `PATH` would choose which binary the
    /// vendor is.
    #[must_use]
    pub fn refused(names: &BTreeMap<String, String>) -> Vec<String> {
        names
            .keys()
            .filter(|variable| !variable.starts_with(FORWARDED_PREFIX))
            .cloned()
            .collect()
    }

    /// Every named value, or the sentence saying which one could not be read.
    pub(super) fn resolve(&self) -> Result<Vec<(String, Secret)>, StoreError> {
        if let Some(variable) = Self::refused(&self.names).first() {
            return Err(StoreError::Misconfigured {
                store: STORE_ID.to_owned(),
                detail: format!(
                    "`{variable}` is named as a 1Password credential and is not an \
                     `{FORWARDED_PREFIX}*` variable. Only the vendor's own credential \
                     variables may be set this way; anything else would choose which \
                     binary runs or which login it finds"
                ),
            });
        }

        let mut resolved = Vec::with_capacity(self.names.len());
        for (variable, name) in &self.names {
            match self.source.resolve(name) {
                Ok(Some(secret)) => resolved.push((variable.clone(), secret)),
                Ok(None) => {
                    return Err(StoreError::Misconfigured {
                        store: STORE_ID.to_owned(),
                        detail: format!(
                            "the 1Password credential `{variable}` is declared to live in \
                             `{name}` of the `{}` store, which holds no such entry",
                            self.source.id()
                        ),
                    });
                }
                Err(error) => {
                    return Err(StoreError::Misconfigured {
                        store: STORE_ID.to_owned(),
                        detail: format!(
                            "the 1Password credential `{variable}` could not be read: {error}"
                        ),
                    });
                }
            }
        }
        Ok(resolved)
    }
}
