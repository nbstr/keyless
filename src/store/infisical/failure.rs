use crate::error::StoreError;
use crate::store::exec::{self, CaptureError};

use super::STORE_ID;
use super::credentials::{ACCESS_TOKEN, VendorCredentials};
use super::store::InfisicalStore;

/// The substring the CLI uses when it is reporting the *child's* exit status
/// rather than a failure of its own.
///
/// Measured against 0.43.114: an unset variable makes `printenv` exit 1, and
/// the CLI reports `failed to wait for command termination: exit status 1`.
/// Infisical's own failures — no project, bad token, no network — carry their
/// own wording and never this one.
///
/// If a future release rewords it, this stops matching and the lookup is
/// reported as a backend error carrying that new wording. The run degrades
/// either way; only the sentence the user reads changes, and it changes to
/// something more informative rather than less.
pub(super) const CHILD_EXIT_MARKER: &str = "exit status";

/// The vendor field that carries an HTTP status back out of a failed call.
///
/// Measured against 0.43.124 on both verbs: a refused login prints
/// `[status-code=401]` and a refused fetch prints `[status-code=401]` or
/// `[status-code=403]` inside its own one-line diagnosis. That field is what
/// tells an authentication failure apart from every other reason a lookup can
/// fail, which is the distinction [`unauthenticated`] exists to draw and the
/// one this adapter must never report as an absence.
const STATUS_CODE_FIELD: &str = "status-code=";

/// Whether a vendor failure was Infisical refusing the login that was presented.
///
/// Reads the vendor's own structured field rather than its prose, because the
/// prose differs per verb — `unable to authenticate with universal auth` on a
/// login, `failed to fetch secrets for path` on a fetch — while the status is
/// the same shape in both. A release that stops printing it stops matching, and
/// the failure is then reported with the vendor's new wording instead: less
/// specific, never wrong.
#[must_use]
pub(super) fn unauthenticated(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    ["401", "403"]
        .iter()
        .any(|code| text.contains(&format!("{STATUS_CODE_FIELD}{code}")))
}

impl InfisicalStore {
    /// What a lookup says when Infisical refused the login it presented.
    ///
    /// Its own sentence, because the alternative is the vendor's — and the
    /// vendor's reads the same whether the identity was revoked, the region is
    /// wrong or the token simply aged out. What must never happen is the third
    /// reading: an authentication failure reported as an absence, which is
    /// indistinguishable from a name that is genuinely not in the vault.
    pub(super) fn refused_login_detail(&self, vendor_said: &str) -> String {
        let renews_itself = self
            .credentials
            .as_ref()
            .is_some_and(|credentials| VendorCredentials::is_an_identity(&credentials.names));
        if renews_itself {
            format!(
                "Infisical refused this daemon's login. The machine identity authenticated \
                 and is not allowed to read this environment and path, so grant it that \
                 scope at the vendor — the name may well be there. The vendor said: \
                 {vendor_said}"
            )
        } else {
            format!(
                "Infisical refused this daemon's login: the access token in `{ACCESS_TOKEN}` \
                 has expired or been revoked. This is not a missing secret. Write a fresh \
                 one with `{} credential`, or store a universal-auth machine identity \
                 instead — the daemon renews one of those itself and never expires. \
                 The vendor said: {vendor_said}",
                crate::DAEMON_NAME
            )
        }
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
}
