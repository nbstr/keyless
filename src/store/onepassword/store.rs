use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::failure::{refused_login, vendor_said};
use super::listing::{ItemRecord, Listed, Matched, match_item};
use super::routing::{Address, Routing};
use super::service_account::ServiceAccount;
use super::{SERVICE_ACCOUNT_TOKEN, STORE_ID};
use crate::config::Config;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::exec::{self, CaptureError, capture};
use crate::store::proton::bounded_listing_ttl;

/// Reads one 1Password item at a time through `op run`.
pub struct OnePasswordStore {
    pub(super) binary: PathBuf,
    pub(super) probe_binary: PathBuf,
    pub(super) routing: Routing,
    pub(super) account: Option<String>,
    pub(super) config_dir: Option<PathBuf>,
    pub(super) timeout: Duration,
    pub(super) listing_ttl: Duration,
    pub(super) credentials: Option<ServiceAccount>,
    /// The pinned vault's items, until they expire. In memory and nowhere
    /// else. Held across the vendor spawn, so several names resolving at once
    /// cost one listing.
    pub(super) listing: Mutex<Option<Listed>>,
}

impl OnePasswordStore {
    /// Construct from a parsed session config.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let settings = &config.stores.onepassword;
        OnePasswordStore::new(
            settings.binary.to_path_buf(),
            settings.probe_binary.to_path_buf(),
            Routing::from_config(config),
        )
        .with_timeout(settings.timeout_ms)
        .with_listing_ttl(settings.listing_ttl_ms)
        .for_account(settings.account.clone())
        .in_config_dir(
            settings
                .config_dir
                .as_deref()
                .map(|path| path.to_path_buf()),
        )
    }

    /// Construct from explicit parts, for the daemon.
    #[must_use]
    pub fn new(binary: PathBuf, probe_binary: PathBuf, routing: Routing) -> Self {
        OnePasswordStore {
            binary,
            probe_binary,
            routing,
            account: None,
            config_dir: None,
            timeout: crate::config::bounded_timeout(crate::config::DEFAULT_TIMEOUT_MS),
            listing_ttl: bounded_listing_ttl(crate::config::default_listing_ttl_ms()),
            credentials: None,
            listing: Mutex::new(None),
        }
    }

    /// Bound one vendor call, in milliseconds. Clamped.
    #[must_use]
    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout = crate::config::bounded_timeout(timeout_ms);
        self
    }

    /// Bound how long a listing is reused, in milliseconds. Clamped.
    #[must_use]
    pub fn with_listing_ttl(mut self, ttl_ms: u64) -> Self {
        self.listing_ttl = bounded_listing_ttl(ttl_ms);
        self
    }

    /// Name the account, as `--account=`. `None` leaves the CLI's own choice.
    #[must_use]
    pub fn for_account(mut self, account: Option<String>) -> Self {
        self.account = account;
        self
    }

    /// Point the CLI at a configuration directory of its own, as `--config=`.
    #[must_use]
    pub fn in_config_dir(mut self, config_dir: Option<PathBuf>) -> Self {
        self.config_dir = config_dir;
        self
    }

    /// Supply the vendor's own login, for a process that carries none.
    #[must_use]
    pub fn with_vendor_credentials(mut self, credentials: Option<ServiceAccount>) -> Self {
        self.credentials = credentials;
        self
    }

    /// The vendor's login, resolved now, or nothing when none was configured.
    pub(super) fn vendor_credentials(&self) -> Result<Vec<(String, Secret)>, StoreError> {
        match &self.credentials {
            Some(credentials) => credentials.resolve(),
            None => Ok(Vec::new()),
        }
    }

    /// The pinned vault's items, from the cache or from the CLI.
    ///
    /// One slot, because there is one vault. The lock is held across the spawn
    /// on purpose: it is what makes "one listing per run" true rather than
    /// probable when a run resolves its names concurrently. A failed fetch
    /// leaves the slot empty so a later name retries.
    pub(super) fn cached_items(&self, vault: &str) -> Result<Arc<Vec<ItemRecord>>, StoreError> {
        let mut slot = self.listing.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(listed) = slot.as_ref()
            && listed.at.elapsed() < self.listing_ttl
        {
            return Ok(Arc::clone(&listed.items));
        }
        let items = Arc::new(self.fetch_items(vault)?);
        *slot = Some(Listed {
            items: Arc::clone(&items),
            at: Instant::now(),
        });
        Ok(items)
    }

    /// One `item list` round trip, parsed.
    fn fetch_items(&self, vault: &str) -> Result<Vec<ItemRecord>, StoreError> {
        let captured = capture(
            self.list_command(vault, &self.vendor_credentials()?),
            self.timeout,
        )
        .map_err(|error| self.unreachable(&error))?;

        if !captured.status.success() {
            let said = vendor_said(&captured.stderr);
            return Err(self.backend(format!(
                "cannot list vault `{vault}`: {}",
                self.explained(&said)
            )));
        }

        serde_json::from_slice::<Vec<ItemRecord>>(&captured.stdout).map_err(|error| {
            // Position only: a listing carries no values, but the rule that a
            // message is never built from stdout has no exceptions.
            self.backend(format!(
                "`item list` did not return JSON this build understands (at line {}, column {})",
                error.line(),
                error.column()
            ))
        })
    }

    /// The one live item `address` names, as a reference the vendor resolves,
    /// or the reason there is none.
    ///
    /// `Ok(None)` is an absence: no item in the vault carries the title or id,
    /// live or archived.
    pub(super) fn reference_for(
        &self,
        vault: &str,
        name: &str,
        address: &Address,
    ) -> Result<Option<String>, StoreError> {
        let items = self.cached_items(vault)?;
        match match_item(&items, &address.item) {
            Matched::One(record) => Ok(Some(address.reference(vault, &record.id))),
            Matched::None => Ok(None),
            Matched::OnlyArchived => Err(self.backend(format!(
                "the only item titled `{}` in vault `{vault}` is archived, so `{name}` will not \
                 resolve against it; restore the item, or point the name at another",
                address.item
            ))),
            Matched::Several(several) => Err(self.backend(format!(
                "{} live items in vault `{vault}` are titled `{}`, so `{name}` names no one \
                 item — put one of these ids in \"item\" instead: {}",
                several.len(),
                address.item,
                several
                    .iter()
                    .map(|record| record.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// A vendor message with the remedy attached, when the message is about
    /// the login.
    pub(super) fn explained(&self, said: &str) -> String {
        if !refused_login(said) {
            return said.to_owned();
        }
        let remedy = if self.credentials.is_some() {
            format!(
                "The daemon's service account was refused. Rewrite `{SERVICE_ACCOUNT_TOKEN}` \
                 with `{} credential`, or check at the vendor that the service account still \
                 exists and can read this vault",
                crate::DAEMON_NAME
            )
        } else {
            "Sign in with `op signin`, and name the account in `stores.onepassword.account` \
             when this machine has more than one"
                .to_owned()
        };
        format!(
            "1Password refused the login, which is not a missing name. {remedy}. The vendor said: {said}"
        )
    }

    pub(super) fn unavailable(&self, detail: impl Into<String>) -> StoreError {
        StoreError::Unavailable {
            store: STORE_ID.to_owned(),
            detail: detail.into(),
        }
    }

    pub(super) fn backend(&self, detail: impl Into<String>) -> StoreError {
        StoreError::Backend {
            store: STORE_ID.to_owned(),
            detail: detail.into(),
        }
    }

    pub(super) fn misconfigured(&self, detail: impl Into<String>) -> StoreError {
        StoreError::Misconfigured {
            store: STORE_ID.to_owned(),
            detail: detail.into(),
        }
    }

    pub(super) fn unreachable(&self, error: &CaptureError) -> StoreError {
        exec::unavailable(STORE_ID, &self.binary, error)
    }

    /// The pinned vault, or the refusal that spawns nothing.
    pub(super) fn vault(&self) -> Result<&str, StoreError> {
        self.routing
            .vault()
            .map_err(|detail| self.misconfigured(detail))
    }

    /// `vault`, when it is the pinned one or unstated.
    ///
    /// The listing verbs take a `--vault` for the backends that have several.
    /// This one has one, and naming another is refused rather than honoured:
    /// enumerating a vault the store was pinned away from is the scoping being
    /// bypassed, one verb over.
    pub(super) fn only_the_pinned_vault(&self, vault: Option<&str>) -> Result<&str, StoreError> {
        let pinned = self.vault()?;
        match vault {
            Some(other) if other != pinned => Err(self.misconfigured(format!(
                "this store is pinned to vault `{pinned}` and will not list `{other}`. Drop \
                 `--vault`, or change `stores.onepassword.vault` if that is the vault you meant"
            ))),
            _ => Ok(pinned),
        }
    }
}
