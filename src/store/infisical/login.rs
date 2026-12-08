use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::exec::{capture, first_line, strip_one_newline};

use super::credentials::{
    ACCESS_TOKEN, IDENTITY_CLIENT_ID, IDENTITY_CLIENT_SECRET, VendorCredentials,
};
use super::store::InfisicalStore;

impl InfisicalStore {
    /// The vendor's login, resolved now, or nothing when none was configured.
    fn vendor_credentials(&self) -> Result<Vec<(String, Secret)>, StoreError> {
        match &self.credentials {
            Some(credentials) => credentials.resolve(),
            None => Ok(Vec::new()),
        }
    }

    /// What the vendor's `run` child is given in order to be authenticated.
    ///
    /// One of two things, and the difference is measured rather than chosen:
    ///
    /// - A configured **access token** is handed straight through, because
    ///   [`ACCESS_TOKEN`] is the variable `run` reads.
    /// - A configured **machine identity** is exchanged for one first, because
    ///   `run` ignores [`IDENTITY_CLIENT_ID`] and [`IDENTITY_CLIENT_SECRET`]
    ///   entirely. The identity itself is then NOT forwarded: only the minted
    ///   token goes to the child, so the long-lived credential reaches exactly
    ///   one process — the login — and no other.
    ///
    /// # Errors
    ///
    /// Whatever [`VendorCredentials::resolve`] could not read, or the sentence
    /// naming a login Infisical refused. Never an absence: a lookup that could
    /// not authenticate has not established that a name is missing.
    pub(super) fn vendor_environment(&self) -> Result<Vec<(String, Secret)>, StoreError> {
        let resolved = self.vendor_credentials()?;
        let declares_an_identity = self
            .credentials
            .as_ref()
            .is_some_and(|credentials| VendorCredentials::is_an_identity(&credentials.names));
        if !declares_an_identity {
            return Ok(resolved);
        }
        let token = self.mint_access_token(&resolved)?;
        Ok(vec![(ACCESS_TOKEN.to_owned(), token)])
    }

    /// Exchange a machine identity for an access token.
    ///
    /// # Errors
    ///
    /// A sentence that says the login was refused and names the entries to
    /// rewrite. It is deliberately not the vendor's line alone: the vendor says
    /// "check your credentials or verify you're using the correct domain", which
    /// is true and does not tell the reader that the credentials in question are
    /// the daemon's own and live in a file only it can read.
    fn mint_access_token(&self, credentials: &[(String, Secret)]) -> Result<Secret, StoreError> {
        let mut captured = capture(self.login_command(credentials), self.timeout)
            .map_err(|error| self.unreachable(&error))?;

        if !captured.status.success() {
            return Err(self.backend(format!(
                "the Infisical machine identity did not authenticate, so no name can be \
                 resolved — this is a login failure and not a missing secret. Rewrite \
                 `{IDENTITY_CLIENT_ID}` and `{IDENTITY_CLIENT_SECRET}` with `{} credential`, \
                 or check that `domain` names the region the identity was created in. \
                 The vendor said: {}",
                crate::DAEMON_NAME,
                first_line(&captured.stderr)
            )));
        }

        let mut bytes = std::mem::take(&mut captured.stdout);
        strip_one_newline(&mut bytes);

        // A token is one opaque word. Anything else means the vendor put
        // something on the stream this code reads as a credential, and setting
        // it as `INFISICAL_TOKEN` would authenticate with a banner. Refusing is
        // the only outcome that cannot be mistaken for a working login.
        if bytes.is_empty() || bytes.iter().any(|byte| byte.is_ascii_whitespace()) {
            return Err(self.backend(format!(
                "`infisical login` succeeded and did not print a single-word access token, \
                 so there is nothing to authenticate `{ACCESS_TOKEN}` with. This adapter \
                 will not guess which part of that output was the token"
            )));
        }

        Secret::from_bytes(bytes)
            .ok_or_else(|| self.backend("the minted access token is not valid UTF-8".to_owned()))
    }
}
