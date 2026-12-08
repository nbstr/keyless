use std::collections::BTreeMap;

use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::Store;

use super::STORE_ID;
use super::environment::FORWARDED_PREFIX;

/// The only variable `infisical run` authenticates with.
///
/// Measured against 0.43.124, and it is the fact the whole daemon-side login
/// turns on: **`run` reads this and nothing else.** Handed
/// [`IDENTITY_CLIENT_ID`] and [`IDENTITY_CLIENT_SECRET`] instead, with no
/// terminal and no keyring, it ignores both, opens a browser login it cannot
/// complete, and exits 1 saying `Failed to automatically trigger login flow`.
/// A machine identity therefore has to be exchanged for one of these before a
/// lookup can happen at all — see [`InfisicalStore::mint_access_token`](super::InfisicalStore::mint_access_token).
pub const ACCESS_TOKEN: &str = "INFISICAL_TOKEN";

/// The client id half of a universal-auth machine identity.
pub const IDENTITY_CLIENT_ID: &str = "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID";

/// The client secret half of a universal-auth machine identity.
pub const IDENTITY_CLIENT_SECRET: &str = "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET";

/// Where the vendor CLI's own login comes from, for a caller that carries none.
///
/// # Why this exists at all
///
/// A session spawns `infisical` and inherits whatever login the CLI already has
/// — on macOS, an item in the calling user's login keychain. A daemon cannot:
/// a login keychain belongs to the uid that unlocked it, so a daemon uid has an
/// empty one, and giving that uid a home directory does not change that. The
/// answer is a machine identity, which the CLI reads from `INFISICAL_*`
/// variables in its environment.
///
/// # Where the value must NOT come from
///
/// **Not the launchd plist.** It is installed world-readable, so an
/// `EnvironmentVariables` entry holding a token would put the credential that
/// unlocks the whole vault in a file every user on the machine can read — the
/// exact hole this project exists to close, re-opened by its own installer.
///
/// **Not `keylessd.json`.** Same reason in a different file: the daemon's config
/// names coordinates, and there is no field in it a value fits in.
///
/// So it comes from a [`Store`] the daemon reads under its own uid, which is a
/// mode-`0600` file [`crate::store::file::FileStore`] refuses to read if
/// anybody else could. The config names the variable and the entry; the value
/// never appears in anything an operator opens.
///
/// # An identity, not a token, and the reason is that nobody is watching
///
/// Two things fit in this file, and they are not equally good.
///
/// An **access token** ([`ACCESS_TOKEN`]) is what the vendor's `run` verb wants,
/// and it is the smaller blast radius: it expires on its own. That is also what
/// rules it out as the only option. It expires at a time nobody chose, there is
/// no operator at the daemon to notice, and what a session sees at that moment
/// is its command running with an unmodified environment. A store that stops
/// working on a schedule it will not announce is a store nobody can rely on.
///
/// A **universal-auth machine identity** ([`IDENTITY_CLIENT_ID`] and
/// [`IDENTITY_CLIENT_SECRET`]) is a long-lived credential on disk, and it
/// renews itself: [`InfisicalStore::mint_access_token`](super::InfisicalStore::mint_access_token) exchanges it for a fresh
/// token per lookup, so there is no expiry to survive. It is revocable at the
/// vendor, scoped to the environments the operator granted it, and it is the
/// arrangement this adapter prefers — [`crate::daemon::config::DaemonConfig`]
/// says so out loud at startup when only a token is named.
///
/// Both are declared the same way and both work; the difference is who has to
/// be awake when the credential ages out.
///
/// # Read per lookup, not held
///
/// The values are resolved when a lookup is about to spawn the vendor, and
/// dropped with the [`Secret`]s that carry them. A rotated credential therefore
/// takes effect without restarting the daemon, and nothing keeps a plaintext
/// copy between calls. One copy does outlive the `Secret`: the one
/// [`std::process::Command`] holds for the spawn, which is the same residency
/// the forwarded variables beside it already have.
///
/// A minted token is held for exactly as long — the lookup that minted it — and
/// is never written anywhere. That is why there is no token cache here: caching
/// one would keep a plaintext credential resident between calls, which is the
/// property this paragraph exists to keep.
pub struct VendorCredentials {
    source: Box<dyn Store>,
    pub(super) names: BTreeMap<String, String>,
}

impl VendorCredentials {
    /// Read the values for `names` — vendor variable to entry name — out of
    /// `source`.
    #[must_use]
    pub fn new(source: Box<dyn Store>, names: BTreeMap<String, String>) -> Self {
        VendorCredentials { source, names }
    }

    /// The named variables this adapter will not set, in the order it reads them.
    ///
    /// Only `INFISICAL_*` is accepted. Without that bound the field is a
    /// general "set any variable on a child process, as the daemon's uid"
    /// primitive: `PATH` would choose which binary the vendor is, and `HOME`
    /// would choose which login it finds. Neither is a thing a credential
    /// mapping needs to express.
    ///
    /// An associated function on the map rather than a method, so a config can
    /// be checked before a store is built from it.
    #[must_use]
    pub fn refused(names: &BTreeMap<String, String>) -> Vec<String> {
        names
            .keys()
            .filter(|variable| !variable.starts_with(FORWARDED_PREFIX))
            .cloned()
            .collect()
    }

    /// Whether these names are a universal-auth machine identity.
    ///
    /// True only when BOTH halves are named. One half alone is not a weaker
    /// identity, it is an unusable one, and [`Self::half_an_identity`] is what
    /// says so rather than letting the pair be silently ignored.
    ///
    /// An associated function on the map, so a config can be classified before
    /// a store is built from it.
    #[must_use]
    pub fn is_an_identity(names: &BTreeMap<String, String>) -> bool {
        names.contains_key(IDENTITY_CLIENT_ID) && names.contains_key(IDENTITY_CLIENT_SECRET)
    }

    /// The half of a machine identity that was named without its other half.
    ///
    /// `None` when both are named or neither is. A pair with one half missing
    /// would otherwise be forwarded to a `run` that ignores it, and the operator
    /// would read the browser-login failure that follows as a network fault.
    #[must_use]
    pub fn half_an_identity(names: &BTreeMap<String, String>) -> Option<&'static str> {
        match (
            names.contains_key(IDENTITY_CLIENT_ID),
            names.contains_key(IDENTITY_CLIENT_SECRET),
        ) {
            (true, false) => Some(IDENTITY_CLIENT_SECRET),
            (false, true) => Some(IDENTITY_CLIENT_ID),
            _ => None,
        }
    }

    /// Every named value, or the sentence saying which one could not be read.
    pub(super) fn resolve(&self) -> Result<Vec<(String, Secret)>, StoreError> {
        if let Some(variable) = Self::refused(&self.names).first() {
            return Err(StoreError::Misconfigured {
                store: STORE_ID.to_owned(),
                detail: format!(
                    "`{variable}` is named as an Infisical credential and is not an \
                     `{FORWARDED_PREFIX}*` variable. Only the vendor's own credential \
                     variables may be set this way; anything else would choose which \
                     binary runs or which login it finds"
                ),
            });
        }

        if let Some(missing) = Self::half_an_identity(&self.names) {
            return Err(StoreError::Misconfigured {
                store: STORE_ID.to_owned(),
                detail: format!(
                    "a universal-auth machine identity is half declared: `{missing}` is \
                     named by nothing, and `infisical run` authenticates with neither half \
                     on its own. Name both, or name `{ACCESS_TOKEN}` instead"
                ),
            });
        }

        let mut resolved = Vec::with_capacity(self.names.len());
        for (variable, name) in &self.names {
            match self.source.resolve(name) {
                Ok(Some(secret)) => resolved.push((variable.clone(), secret)),
                // Named and missing is a misconfiguration, not an absence: the
                // operator wrote down where the credential lives and it is not
                // there, so every Infisical name degrades and the message says
                // which entry to write rather than which vault to search.
                Ok(None) => {
                    return Err(StoreError::Misconfigured {
                        store: STORE_ID.to_owned(),
                        detail: format!(
                            "the Infisical credential `{variable}` is declared to live in \
                             `{name}` of the `{}` store, which holds no such entry",
                            self.source.id()
                        ),
                    });
                }
                Err(error) => {
                    return Err(StoreError::Misconfigured {
                        store: STORE_ID.to_owned(),
                        detail: format!(
                            "the Infisical credential `{variable}` could not be read: {error}"
                        ),
                    });
                }
            }
        }
        Ok(resolved)
    }
}
