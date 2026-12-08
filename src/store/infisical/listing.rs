use std::collections::BTreeSet;

use crate::error::StoreError;
use crate::store::discover::{Discover, FieldSummary, ItemSummary};
use crate::store::envnames;
use crate::store::exec::{capture, first_line};

use super::STORE_ID;
use super::environment::forwarded_vars;
use super::store::InfisicalStore;

/// The subcommand the listing probe runs `keyless` as.
///
/// Two leading underscores because it is not a verb anybody types: it is one
/// half of a wire protocol whose other half is [`InfisicalStore::items`]. It is
/// hidden from `--help` for the same reason `get` is — the verb list is a
/// security property a reader must be able to check at a glance — and unlike
/// `get` it is hidden without being a refusal, because it does something.
pub const NAMES_VERB: &str = "__names";

/// One environment-and-folder pair a listing can be taken at.
///
/// The same two coordinates [`Route`](super::Route) carries, without the key — because a
/// listing is the question "which keys are here?", so a key would be an answer
/// smuggled into the question.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    /// The environment slug. Never defaulted; see the module docs.
    pub env: String,
    /// The folder path, defaulted to the vendor's own `/`.
    pub path: String,
}

impl Location {
    /// The one field a listing shows, in the spelling `ls` already prints:
    /// `staging:/backend`.
    #[must_use]
    pub fn describe(&self) -> String {
        format!("{}:{}", self.env, self.path)
    }

    /// Read the `--vault` form: `staging`, or `staging:/backend`.
    ///
    /// The path half is optional and falls back to `default_path`, which is the
    /// same field `resolve` defaults a route's path from — so a location typed
    /// with no path points where an undeclared name of the config would.
    ///
    /// # Errors
    ///
    /// A sentence naming the accepted form, when the environment half is empty.
    /// An environment is never guessed here for the same reason it is never
    /// guessed in a lookup: `prod` and `staging` hold the same key names.
    pub fn parse(spec: &str, default_path: &str) -> Result<Location, String> {
        let (env, path) = match spec.split_once(':') {
            Some((env, path)) => (env.trim(), path.trim()),
            None => (spec.trim(), ""),
        };
        if env.is_empty() {
            return Err(format!(
                "`{spec}` names no Infisical environment. Write it as `<env>` or \
                 `<env>:<path>`, for example `staging` or `staging:/backend` — \
                 the same coordinate `{} ls` prints beside every Infisical name",
                crate::NAME
            ));
        }
        let path = if path.is_empty() {
            default_path.to_owned()
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            // The vendor's paths are absolute. Accepting `staging:backend` and
            // fixing it is kinder than a 404 from the API that says the folder
            // was not found.
            format!("/{path}")
        };
        Ok(Location {
            env: env.to_owned(),
            path,
        })
    }
}

impl InfisicalStore {
    /// The names the store holds at one location, and nothing else.
    ///
    /// The subtraction is exact, because the baseline is not a guess about what
    /// a shell might carry: [`names_command`](Self::names_command) cleared the
    /// environment and set exactly [`forwarded_vars`], so that is what comes
    /// back out.
    ///
    /// Filtering by the SET rather than by [`is_forwarded`](super::environment::is_forwarded) is the difference
    /// between hiding what was forwarded and hiding what COULD have been. On a
    /// machine with no proxy configured, nothing forwards `HTTPS_PROXY` — so a
    /// secret of that name is a real secret and gets listed.
    pub(super) fn names_at(
        &self,
        at: &Location,
        probe: &std::path::Path,
    ) -> Result<Vec<String>, StoreError> {
        let baseline: BTreeSet<String> = forwarded_vars()
            .into_iter()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        // `vendor_environment`, never `vendor_credentials`. The difference is
        // the promise [`VendorCredentials`] makes: a machine identity is minted
        // into a short-lived token first, and only the token reaches the child,
        // so the long-lived credential is handed to exactly one process — the
        // login. This path forwarded the identity itself, which was a promise
        // the code contradicted and, separately, a spawn that could not have
        // worked: `infisical run` ignores both halves of an identity.
        //
        // It costs a second spawn when an identity is configured, the same way
        // a lookup does: one to mint, one to list.
        let captured = capture(
            self.names_command(at, probe, &self.vendor_environment()?),
            self.timeout,
        )
        .map_err(|error| self.unreachable(&error))?;

        if !captured.status.success() {
            // stderr only, as everywhere in this crate. Measured against
            // 0.43.114: a bad environment, a bad folder and a bad login all
            // answer with the vendor's own sentence and an EMPTY stdout, so
            // there is nothing on the other stream to be tempted by.
            return Err(self.backend(format!(
                "cannot list {}: {}",
                at.describe(),
                first_line(&captured.stderr)
            )));
        }

        // Sorted, because the order an environment comes back in carries no
        // meaning — unlike a vault listing, where the vendor's order is at
        // least the vendor's. A stable order is what makes two listings of one
        // coordinate diffable.
        let mut names: Vec<String> = envnames::parse(&captured.stdout)
            .map_err(|detail| self.backend(format!("cannot list {}: {detail}", at.describe())))?
            .into_iter()
            .filter(|name| !baseline.contains(name))
            .collect();
        names.sort();
        Ok(names)
    }
}

impl Discover for InfisicalStore {
    fn id(&self) -> &str {
        STORE_ID
    }

    fn items(&self, vault: Option<&str>) -> Result<Vec<ItemSummary>, StoreError> {
        // The listing is taken from a child of this binary, so the binary has to
        // be able to name itself. A build that cannot is reported rather than
        // guessed at: `argv[0]` would be a guess, and on a machine where it is
        // wrong the guess spawns something else entirely.
        let probe = std::env::current_exe().map_err(|error| {
            self.unavailable(format!(
                "cannot locate the running `{}` binary, which is the listing probe: {error}",
                crate::NAME
            ))
        })?;

        let locations = match vault {
            Some(spec) => vec![
                Location::parse(spec, &self.routing.default_path)
                    .map_err(|detail| self.misconfigured(detail))?,
            ],
            None => {
                let declared = self.routing.declared_locations();
                if declared.is_empty() {
                    // The example is a METAVARIABLE, never a real coordinate.
                    // `tests/publication.rs` reads the token after `--vault ` in
                    // any published file and fails on anything that is not an
                    // allowlisted decoy — a spelled-out `<env>:<path>` is the
                    // form that teaches the shape without naming an account.
                    return Err(self.misconfigured(format!(
                        "no Infisical coordinate is declared anywhere, so there is nothing to \
                         list. Name one — `{} items --store infisical --vault <env>:<path>` — or put \
                         \"env\" on a name under `secrets`. There is no default environment, \
                         because `prod` and `staging` hold the same key names",
                        crate::NAME
                    )));
                }
                declared
            }
        };

        let mut summaries = Vec::new();
        for at in locations {
            let vault = at.describe();
            summaries.extend(self.names_at(&at, &probe)?.into_iter().map(|key| {
                ItemSummary {
                    // A key IS this backend's identity: an environment holds one
                    // value per key, so there is no second item a title could
                    // collide with and nothing separate to report. Set to the
                    // key rather than left empty, so a consumer keying on the id
                    // holds one entry per secret here too.
                    id: key.clone(),
                    vault: vault.clone(),
                    // What a config entry's `key` must match, and what its
                    // `name` defaults to.
                    title: key,
                    // Infisical has no trash and no per-secret state: a key that
                    // reached the child's environment is a key `run` resolves.
                    // The word is the resolver's own allowlist value, so
                    // `is_active` agrees with what a lookup would do.
                    state: "Active".to_owned(),
                    // One word, because this backend has one kind of thing. A
                    // richer answer — shared against personal, imported against
                    // direct — is not in what an environment can say.
                    kind: "secret".to_owned(),
                }
            }));
        }
        Ok(summaries)
    }

    fn fields(&self, _vault: Option<&str>, item: &str) -> Result<Vec<FieldSummary>, StoreError> {
        // An honest absence rather than a fabricated single field named after
        // the item. `fields` exists because a Proton item is a record with
        // several values in it and a config entry has to name one; an Infisical
        // secret is one value, so the coordinate is complete without a field and
        // a config entry that sets one is wrong rather than incomplete.
        Err(self.backend(format!(
            "an Infisical secret is a single value, so `{item}` has no fields to choose between \
             and a config entry needs no \"field\". `{} items --store infisical --vault <env>:<path>` \
             lists the keys, and a key goes in \"key\"",
            crate::NAME
        )))
    }
}
