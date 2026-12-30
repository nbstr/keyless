use std::collections::{BTreeMap, BTreeSet};

use crate::config::{Config, SecretRoute};

use super::listing::Location;

/// What stands where an environment would go, when a name has none.
///
/// A word rather than a blank, because a blank column reads as "nothing to say
/// here" and this is the opposite: it is the one fact that stops the name
/// resolving.
pub const NO_ENV: &str = "no-env";

/// Where one name points, before an environment is known to exist.
///
/// `env` is an `Option` because [there is no default](super#there-is-no-default-environment-and-that-is-the-point).
/// `None` is not a value to substitute for; it is a name that cannot be looked
/// up, and the type says so rather than leaving it to a caller to remember.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The environment slug, from the name's own `env` or from `--env`.
    pub env: Option<String>,
    /// The folder path. Defaults to `/`, which is the vendor's own default.
    pub path: String,
    /// The key read at that coordinate. Defaults to the name itself.
    pub key: String,
}

impl Route {
    /// Where it points, in one field: `staging:/backend`, or `no-env:/backend`.
    #[must_use]
    pub fn describe(&self) -> String {
        format!("{}:{}", self.env.as_deref().unwrap_or(NO_ENV), self.path)
    }
}

/// Every declared name's Infisical coordinates, plus what an undeclared one gets.
///
/// Public, so the adapter and anything that reports where a name points read one
/// answer and cannot disagree. A listing that showed a different environment from
/// the one the lookup uses would be worse than showing none at all — it would be
/// the same invisible-environment hazard, wearing the clothes of the fix.
#[derive(Debug, Clone, Default)]
pub struct Routing {
    pub(super) default_path: String,
    invocation_env: Option<String>,
    routes: BTreeMap<String, Route>,
    /// Whether the caller of THIS process could have named an environment.
    ///
    /// Not a setting and not readable from any config file: it is decided by
    /// which constructor ran, because it is a fact about the host rather than
    /// about a configuration. A session's caller can pass
    /// `keyless run --env <slug>`; a daemon's caller cannot, because the wire
    /// protocol has no field for one.
    ///
    /// It changes exactly one thing — the sentence in
    /// [`Routing::missing_env_detail`] — and it must never come to change what
    /// resolves. Telling a daemon user to pass a flag their client cannot send
    /// is a remedy that reads as correct and does nothing, which is how somebody
    /// spends an afternoon editing the wrong config file.
    caller_can_name_an_environment: bool,
}

impl Routing {
    /// Read the config, with the environment this invocation supplied, if any.
    #[must_use]
    pub fn from_config(config: &Config, invocation_env: Option<&str>) -> Self {
        let settings = &config.stores.infisical;
        Self::build(
            &config.secrets,
            &settings.path,
            invocation_env.map(str::to_owned),
            true,
        )
    }

    /// A routing that has no invocation environment and cannot be given one.
    ///
    /// **The absence is the security property, and it is a constructor rather
    /// than a `None` argument so that no call site can supply one by editing a
    /// parameter.** With no invocation environment, a name that declares no
    /// `env` of its own has no environment at all, and
    /// [`InfisicalStore::coordinates`](super::InfisicalStore::coordinates) refuses it before anything is spawned —
    /// so a caller-supplied name that appears in no config reaches neither a
    /// process nor the network. Measured: with an invocation environment, an
    /// invented name spawns the vendor as
    /// `run --env=<slug> --path=/ … -- printenv <that name>`; without one, no
    /// vendor process is created at all.
    ///
    /// This is what the daemon uses. Its wire protocol carries no environment
    /// field ([`crate::ipc::protocol::Request`]), so there is nothing for a
    /// client to say and nothing for the daemon to pass on — which turns the
    /// adapter's worst historical hazard, an invented name resolving against
    /// production, into something the daemon cannot express.
    ///
    /// Do not add an environment parameter here, and do not give the daemon a
    /// default environment to fill in: the precondition is negative and free,
    /// and an option is a thing somebody sets at 2am to make a name resolve.
    #[must_use]
    pub fn without_invocation_env(
        secrets: &BTreeMap<String, SecretRoute>,
        default_path: &str,
    ) -> Self {
        Self::build(secrets, default_path, None, false)
    }

    /// The shared projection: declared routes, resolved against the defaults.
    fn build(
        secrets: &BTreeMap<String, SecretRoute>,
        default_path: &str,
        invocation_env: Option<String>,
        caller_can_name_an_environment: bool,
    ) -> Self {
        let routes = secrets
            .iter()
            .map(|(name, route)| {
                let resolved = Route {
                    // The name's own `env` outranks `--env`. The flag is a
                    // blanket for names that say nothing; a name that states
                    // where it lives must not be repainted by it.
                    env: route.env.clone().or_else(|| invocation_env.clone()),
                    path: route
                        .path
                        .clone()
                        .unwrap_or_else(|| default_path.to_owned()),
                    key: route.key.clone().unwrap_or_else(|| name.clone()),
                };
                (name.clone(), resolved)
            })
            .collect();

        Routing {
            default_path: default_path.to_owned(),
            invocation_env,
            routes,
            caller_can_name_an_environment,
        }
    }

    /// Why a name with no environment cannot be looked up, and how to fix it
    /// **here**.
    ///
    /// Written once, because this sentence is the whole migration: a config that
    /// used to lean on a machine-wide default gets these words instead of a
    /// value from the wrong environment, and it has to be good enough to act on
    /// without anybody explaining it.
    ///
    /// Two versions, and the difference is which file the reader should open.
    /// A session has two ways to supply an environment and the sentence offers
    /// both. A daemon's caller has neither: its per-name `env` lives in
    /// `keylessd.json`, which the calling user cannot write, and `--env` cannot
    /// cross the socket. Offering a session's remedy there would send the reader
    /// to edit a file that does not decide the question — the same fault as the
    /// ambiguity message in [`crate::daemon::resolver`], fixed the same way and
    /// in the same words.
    #[must_use]
    pub fn missing_env_detail(&self, name: &str) -> String {
        if self.caller_can_name_an_environment {
            format!(
                "`{name}` has no Infisical environment. Infisical requires one on every \
                 call and `keyless` does not default it, because a default resolves a \
                 name you never declared against whichever environment this machine \
                 happens to name. Give it one: put \"env\": \"staging\" on \"{name}\" \
                 under `secrets`, or pass `keyless run --env staging` for the whole \
                 command. A name's own `env` wins over the flag."
            )
        } else {
            format!(
                "`{name}` has no Infisical environment. Infisical requires one on every \
                 call and `keylessd` does not default it, because a default resolves a \
                 name you never declared against whichever environment this machine \
                 happens to name. Give it one where the daemon reads it: put \
                 \"env\": \"staging\" on \"{name}\" under `secrets` in keylessd's own \
                 config file, not this session's — a session cannot name an environment \
                 for a daemon, because that would be a client choosing its own tenant."
            )
        }
    }

    /// Where `name` points. An undeclared name looks itself up as the key, at
    /// the default path — and with an environment only if the invocation gave
    /// one, which is what stops an invented name reaching a real vault.
    #[must_use]
    pub fn route(&self, name: &str) -> Route {
        self.routes.get(name).cloned().unwrap_or_else(|| Route {
            env: self.invocation_env.clone(),
            path: self.default_path.clone(),
            key: name.to_owned(),
        })
    }

    /// Every distinct coordinate the config's own names point at.
    ///
    /// This is what `items` lists when nobody named a location, and the choice
    /// is the answer to "should a listing verb enumerate a whole store?".
    /// **It does not.** The config is an allowlist, so with no `--vault` the
    /// verb reports the coordinates already written down in it and no others —
    /// which is exactly the set somebody setting up a name needs to see. A
    /// coordinate nobody declared is reachable only by naming it, which makes
    /// enumerating the store a thing a person does on purpose rather than a
    /// default.
    ///
    /// Ordered and deduplicated, so two names in one folder cost one listing.
    pub(super) fn declared_locations(&self) -> Vec<Location> {
        let mut seen: BTreeSet<Location> = self
            .routes
            .values()
            .filter_map(|route| {
                route.env.as_ref().map(|env| Location {
                    env: env.clone(),
                    path: route.path.clone(),
                })
            })
            .collect();
        if let Some(env) = &self.invocation_env {
            seen.insert(Location {
                env: env.clone(),
                path: self.default_path.clone(),
            });
        }
        seen.into_iter().collect()
    }

    /// Coordinates a health check may use, without inventing an environment.
    ///
    /// The invocation's own environment first, then the first declared name that
    /// has one — taken with that name's path so the pair is coherent. Borrowing
    /// an environment somebody wrote down is not the same as defaulting one:
    /// nothing here supplies an environment that appears nowhere in the config
    /// or on the command line.
    ///
    /// `BTreeMap` iteration is ordered by name, so "first" is deterministic
    /// rather than whatever a hash happened to produce.
    pub(super) fn health_coordinates(&self) -> Option<Coordinates> {
        if let Some(env) = self.invocation_env.clone() {
            return Some(Coordinates {
                env,
                path: self.default_path.clone(),
                key: HEALTH_KEY.to_owned(),
            });
        }
        self.routes.values().find_map(|route| {
            route.env.clone().map(|env| Coordinates {
                env,
                path: route.path.clone(),
                key: HEALTH_KEY.to_owned(),
            })
        })
    }
}

/// The variable a health check asks for.
///
/// Already in this process's environment and not a credential, so proving the
/// whole chain works reads none of the user's secrets.
const HEALTH_KEY: &str = "PATH";

/// Where one name lives in Infisical, once an environment is known.
///
/// The type a probe can be built from — which is why [`Route`] and this are
/// separate types rather than one type with an `Option`. There is no way to
/// construct a probe without an environment, so no code path can forget to
/// check for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Coordinates {
    pub(super) env: String,
    pub(super) path: String,
    pub(super) key: String,
}
