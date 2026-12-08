use std::path::PathBuf;
use std::time::Duration;

use crate::config::Config;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::Store;
use crate::store::exec::{capture, first_line, strip_one_newline};

use super::STORE_ID;
use super::credentials::VendorCredentials;
use super::environment::{forwarded_value, shadowed_detail};
use super::failure::{CHILD_EXIT_MARKER, unauthenticated};
use super::routing::{Coordinates, Routing};

/// Reads one secret at a time through `infisical run`.
pub struct InfisicalStore {
    pub(super) binary: PathBuf,
    pub(super) probe_binary: PathBuf,
    pub(super) routing: Routing,
    pub(super) project_id: Option<String>,
    pub(super) config_dir: Option<PathBuf>,
    pub(super) domain: Option<String>,
    pub(super) timeout: Duration,
    pub(super) credentials: Option<VendorCredentials>,
}

impl InfisicalStore {
    /// Construct from a parsed config and this invocation's `--env`, if any.
    #[must_use]
    pub fn from_config(config: &Config, invocation_env: Option<&str>) -> Self {
        let settings = &config.stores.infisical;
        InfisicalStore::new(
            settings.binary.to_path_buf(),
            settings.probe_binary.to_path_buf(),
            Routing::from_config(config, invocation_env),
        )
        .with_timeout(settings.timeout_ms)
        .in_project(
            settings.project_id.clone(),
            settings
                .config_dir
                .as_deref()
                .map(|path| path.to_path_buf()),
        )
    }

    /// Construct from explicit parts.
    ///
    /// For a caller whose configuration is not a session's — the daemon, which
    /// reads its own file and builds its [`Routing`] with
    /// [`Routing::without_invocation_env`]. Shaped like
    /// [`crate::store::keychain::KeychainStore::new`] beside it, so the two
    /// daemon-side constructions read the same way.
    #[must_use]
    pub fn new(binary: PathBuf, probe_binary: PathBuf, routing: Routing) -> Self {
        InfisicalStore {
            binary,
            probe_binary,
            routing,
            project_id: None,
            config_dir: None,
            domain: None,
            timeout: crate::config::bounded_timeout(crate::config::DEFAULT_TIMEOUT_MS),
            credentials: None,
        }
    }

    /// Point the vendor at one Infisical instance.
    ///
    /// `None` leaves the CLI on its own default, which is the US cloud. That
    /// default is not a safe silence: an identity minted in another region
    /// authenticates against nothing there, and the operator reads a refusal
    /// about their credentials rather than about their region.
    ///
    /// Passed on the command line rather than left to `INFISICAL_DOMAIN`,
    /// because the environment handed to the vendor is cleared and a daemon
    /// under launchd carries no such variable to forward. It is a coordinate,
    /// not a credential — the same kind of thing as
    /// [`in_project`](Self::in_project) — so it belongs in a config an operator
    /// can read.
    #[must_use]
    pub fn at_domain(mut self, domain: Option<String>) -> Self {
        self.domain = domain;
        self
    }

    /// Supply the vendor's own login, for a process that carries none.
    ///
    /// `None` leaves the vendor authenticating from whatever `INFISICAL_*` this
    /// process already has, which is what a session does. See
    /// [`VendorCredentials`].
    #[must_use]
    pub fn with_vendor_credentials(mut self, credentials: Option<VendorCredentials>) -> Self {
        self.credentials = credentials;
        self
    }

    /// Bound one lookup, in milliseconds. Clamped by
    /// [`crate::config::bounded_timeout`], so a config cannot switch the
    /// deadline off by naming a large enough number.
    #[must_use]
    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout = crate::config::bounded_timeout(timeout_ms);
        self
    }

    /// Name the project, for when the working directory has no `.infisical.json`.
    ///
    /// **A daemon's working directory is `/`**, so it never walks up into a
    /// checkout the way a session does. One of these two is what makes a
    /// daemon-hosted lookup resolvable at all.
    #[must_use]
    pub fn in_project(mut self, project_id: Option<String>, config_dir: Option<PathBuf>) -> Self {
        self.project_id = project_id;
        self.config_dir = config_dir;
        self
    }

    /// The coordinates for a name, or the sentence saying why there are none.
    ///
    /// The error path spawns nothing and reaches no network: a name with no
    /// environment is not a failed lookup, it is a lookup that never happened.
    pub(super) fn coordinates(&self, name: &str) -> Result<Coordinates, StoreError> {
        let route = self.routing.route(name);
        match route.env {
            Some(env) => Ok(Coordinates {
                env,
                path: route.path,
                key: route.key,
            }),
            None => Err(self.misconfigured(self.routing.missing_env_detail(name))),
        }
    }
}

impl Store for InfisicalStore {
    fn id(&self) -> &str {
        STORE_ID
    }

    fn resolve(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        let at = self.coordinates(name)?;
        // Both halves of what the child will carry under `at.key`, read BEFORE
        // the spawn and from the same values the spawn hands over — so the
        // comparison below is against the exact bytes that went in rather than
        // against a second reading of something that could have changed in
        // between.
        //
        // The second half is the one that was missing. `forwarded_value` reads
        // THIS process's environment, and the daemon's minted `INFISICAL_TOKEN`
        // is never in it: it is set on the child alone. So a declared secret
        // whose key is `INFISICAL_TOKEN` came back as the daemon's own access
        // token, with no collision reported — the blind spot the shadow check
        // exists to close, in the one variable this adapter itself injects.
        let forwarded = forwarded_value(&at.key);
        let vendor = self.vendor_environment()?;
        let mut captured = capture(self.probe_command(&at, &vendor), self.timeout)
            .map_err(|error| self.unreachable(&error))?;

        if !captured.status.success() {
            // stdout is empty on every failure path the CLI has, so reading it
            // here would be reading nothing — but the rule stands regardless:
            // a message is built from stderr only.
            let detail = first_line(&captured.stderr);
            if detail.contains(CHILD_EXIT_MARKER) {
                // The probe ran and reported the variable unset. That is an
                // answer — "this store does not have it" — not a failure.
                return Ok(None);
            }
            // Checked BEFORE the generic path, because a refused login and a
            // missing name are the two outcomes an operator most needs told
            // apart and the vendor's own wording does not tell them apart.
            if unauthenticated(&captured.stderr) {
                return Err(self.backend(self.refused_login_detail(&detail)));
            }
            return Err(self.backend(detail));
        }

        // Moved out rather than borrowed, so the only remaining copy is the one
        // `Secret::from_bytes` is about to zeroize.
        let mut bytes = std::mem::take(&mut captured.stdout);
        strip_one_newline(&mut bytes);

        if bytes.is_empty() {
            // `printenv` exits 0 for a variable that is set and empty. An empty
            // credential is a misconfiguration worth naming rather than an
            // absence, which is how the keychain adapter treats it too.
            return Err(self.backend(format!(
                "{} is set but empty at {} {}",
                at.key, at.env, at.path
            )));
        }

        // The names the clearing cannot make exact: a key the vendor itself
        // needs. Returning one of these would hand the caller's own `PATH` back
        // as a credential, stamped `INJECTED` — or, in the case the second arm
        // covers, hand back the daemon's own access token as the value of a
        // secret it went to Infisical to fetch.
        let shadowed = forwarded.as_ref().is_some_and(|value| {
            bytes == std::os::unix::ffi::OsStrExt::as_bytes(value.as_os_str())
        }) || vendor
            .iter()
            .any(|(variable, secret)| variable == &at.key && bytes == secret.expose().as_bytes());
        if shadowed {
            return Err(self.backend(shadowed_detail(&at.key)));
        }

        Secret::from_bytes(bytes)
            .map(Some)
            .ok_or_else(|| self.backend(format!("{} is not valid UTF-8", at.key)))
    }

    fn health(&self) -> Result<(), StoreError> {
        // End to end: binary present, login valid, network reachable, project
        // resolvable. The probe asks for `PATH`, which this process already has
        // and which is not a credential, so a health check reads no secret of
        // the user's — while still proving the whole chain works.
        //
        // It does make the CLI fetch the environment's secrets into its own
        // memory, as any `infisical run` does. That is the cost of checking the
        // thing that actually breaks; a `--version` check would prove only that
        // a file exists.
        //
        // With no environment anywhere, the check is reported as a problem
        // rather than skipped: a backend that is enabled and can resolve nothing
        // is exactly what `doctor` exists to say out loud.
        let Some(at) = self.routing.health_coordinates() else {
            return Err(self.misconfigured(
                "no Infisical environment is declared anywhere, so no name can resolve. \
                 Put \"env\" on each name under `secrets`, or pass \
                 `keyless run --env <slug>` per command",
            ));
        };
        let captured = capture(
            self.probe_command(&at, &self.vendor_environment()?),
            self.timeout,
        )
        .map_err(|error| self.unreachable(&error))?;

        if captured.status.success() {
            Ok(())
        } else if unauthenticated(&captured.stderr) {
            Err(self.unavailable(self.refused_login_detail(&first_line(&captured.stderr))))
        } else {
            Err(self.unavailable(first_line(&captured.stderr)))
        }
    }
}
