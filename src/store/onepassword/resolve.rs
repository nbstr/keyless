use super::STORE_ID;
use super::environment::REFERENCE_SCHEME;
use super::failure::vendor_said;
use super::store::OnePasswordStore;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::Store;
use crate::store::exec::{capture, strip_one_newline};
use crate::store::proton::resolve_executable;

/// What the vendor's masking substitutes for a value, lower-cased.
///
/// Measured: the literal `<concealed by 1Password>` is in the 2.39.0 binary.
/// The guard that uses it is a second line of defence behind `--no-masking`,
/// never the only one.
const CONCEALED_MARKER: &str = "concealed by 1password";

/// Whether the bytes read back are the vendor's concealment placeholder.
pub(super) fn looks_concealed(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .to_ascii_lowercase()
        .contains(CONCEALED_MARKER)
}

/// Whether the bytes read back are the reference itself, unresolved.
///
/// `op run` with nothing to resolve runs the child untouched (measured), so a
/// probe whose reference the vendor did not recognise as one would read the
/// literal `op://…` back out of `printenv` and, without this, inject it as the
/// credential.
pub(super) fn looks_unresolved(bytes: &[u8]) -> bool {
    bytes.starts_with(REFERENCE_SCHEME.as_bytes())
}

impl Store for OnePasswordStore {
    fn id(&self) -> &str {
        STORE_ID
    }

    fn resolve(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        // Both refusals spawn nothing: no vault is a store that cannot look
        // anything up, and a bad entry is one line of the config file.
        let vault = self.vault()?;
        let address = self
            .routing
            .address(name)
            .map_err(|detail| self.misconfigured(detail))?;

        let Some(reference) = self.reference_for(vault, name, &address)? else {
            return Ok(None);
        };

        let mut captured = capture(
            self.probe_command(&reference, &self.vendor_environment()?),
            self.timeout,
        )
        .map_err(|error| self.unreachable(&error))?;

        if !captured.status.success() {
            // stderr only. The vendor's failures leave stdout empty and the
            // rule stands regardless.
            let said = vendor_said(&captured.stderr);
            return Err(self.backend(self.explained(&said)));
        }

        let mut bytes = std::mem::take(&mut captured.stdout);
        strip_one_newline(&mut bytes);

        if bytes.is_empty() {
            return Err(self.backend(format!(
                "`{}` of `{}` in vault `{vault}` is set but empty",
                address.field, address.item
            )));
        }
        if looks_unresolved(&bytes) {
            return Err(self.backend(format!(
                "the vendor ran the probe without resolving the reference for `{}`, so what \
                 came back is the reference itself and not a value; check that `op run` \
                 still reads references out of its environment",
                address.item
            )));
        }
        if looks_concealed(&bytes) {
            return Err(self.backend(
                "the value came back concealed; `--no-masking` was not honoured".to_owned(),
            ));
        }

        Secret::from_bytes(bytes)
            .map(Some)
            .ok_or_else(|| self.backend(format!("`{}` is not valid UTF-8", address.field)))
    }

    /// Local preconditions, then the round trip every lookup starts with.
    ///
    /// **The verb a lookup runs, and no other.** This used to be `op vault get
    /// <vault>`, which no lookup has ever run — lookups run `item list` and
    /// then `run`. That gap is not theoretical: the vendor grants a service
    /// account a vault as `--vault <name>:read_items`, an **item** permission,
    /// while `vault get` reads the vault **record**. An identity allowed one
    /// and refused the other is the ordinary arrangement, and against it the
    /// report printed a green row over a store where nothing resolves.
    ///
    /// Not `run`, and that reason is measured: `op run` with nothing to resolve
    /// runs its child without authenticating at all, so a check built on it
    /// would print green over a dead login. The listing authenticates, names
    /// the vault, and reads no value — every byte it prints is a coordinate.
    ///
    /// What it still does not establish is the second half of a lookup: that
    /// `op run` resolves a reference on this machine. Nothing short of reading
    /// a value can establish that, which is what `doctor --probe` is for, and
    /// the row says so rather than letting `proven` carry the claim.
    fn health(&self) -> Result<(), StoreError> {
        let vault = self.vault()?;

        if resolve_executable(&self.binary).is_none() {
            return Err(self.unavailable(format!(
                "`{}` is not on PATH or is not executable",
                self.binary.display()
            )));
        }

        self.cached_items(vault).map(|_| ()).map_err(|error| {
            match error {
                // The verb is a lookup's and so is its `Backend` wording, but a
                // health check's verdict is about whether this machine is set
                // up — the `Unavailable` half of the report. Re-labelled here so
                // that changing WHICH verb proves the store did not also change
                // which colour a refused login prints in.
                StoreError::Backend { detail, .. } => self.unavailable(detail),
                other => other,
            }
        })
    }
}

impl OnePasswordStore {
    /// What the vendor's child is given in order to be authenticated: the
    /// configured credential, verbatim. There is no exchange to perform.
    pub(super) fn vendor_environment(&self) -> Result<Vec<(String, Secret)>, StoreError> {
        self.vendor_credentials()
    }
}
