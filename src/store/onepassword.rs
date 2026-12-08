//! 1Password, via `op run`, pinned to exactly one vault.
//!
//! # What this backend is for
//!
//! One vault, named once in the config, and nothing this store does can reach
//! another. That is the whole design: an agent given this backend gets the
//! items somebody deliberately put in that vault, and the rest of the account
//! stays where it is. Every coordinate this adapter builds starts
//! `op://<that vault>/`, a name whose own entry says a different vault is
//! refused before anything is spawned, and `items` will not list a vault it was
//! not pinned to. See [`crate::config::OnePasswordConfig::vault`].
//!
//! **Locally that is an allowlist, not a boundary.** The vendor CLI inherits
//! whatever login the calling user has, and a session that can run `keyless`
//! can run `op read` against every vault that login sees. The boundary is the
//! identity: a 1Password **service account** is minted with access to named
//! vaults and no others, and the vendor refuses it everything else. Handed to a
//! session it is a token in a shell; handed to [`crate::daemon`], it lives in a
//! file only the daemon's uid can read, and the socket carries names and values
//! but never the token. See [`ServiceAccount`] for that arrangement.
//!
//! # Status: `op` 2.39.0 on macOS, 2026-08-31
//!
//! Every claim below is marked. **Measured** means the real CLI was run and the
//! sentence is what it did. **Documented** means the vendor's own `--help` or
//! reference documentation, with no signed-in account to check it against —
//! the authenticated path has not been exercised, and the README's *Not built
//! yet* says so. The stubs in `tests/support` encode the documented shapes, and
//! a disagreement between a stub and the real CLI is a bug in the stub, never a
//! finding about this adapter.
//!
//! | Observation | Status | Consequence here |
//! |---|---|---|
//! | `op run` reads `op://` references out of its environment and hands the child the values | documented | the lookup is a `run` whose child is `printenv` |
//! | `op run` masks values in the child's output as `<concealed by 1Password>` unless `--no-masking` is passed | measured (the marker is in the binary; the flag is in `--help`) | `--no-masking` on every probe, and a concealed value is refused |
//! | `op run` with **no** reference in its environment runs the child without authenticating at all | measured | a health check cannot be built on `run`; it lists the vault instead |
//! | with more than one account configured and no sign-in, every authenticated verb fails with `multiple accounts found. Use the --account flag …`, exit 1 | measured | `account` is a config field and is passed as `--account=` |
//! | a bogus `OP_SERVICE_ACCOUNT_TOKEN` fails with `DecodeSACredentials`, exit 9 on `vault get` and exit 1 under `run` | measured | that wording is read as a refused login, never as a missing name |
//! | `op` finds its account list under `env -i` with only `HOME` and `PATH` | measured | the probe runs in a cleared environment |
//! | `op item list --vault … --format json` prints ids, titles and categories and no field content; archived items carry `"state": "ARCHIVED"` and appear only with `--include-archive` | documented | the listing is how a title becomes an id, how an archived item is refused, and the health check |
//! | `op item get … --format json` prints every field **including its value** | documented | `fields` parses it in memory, scrubs it on drop, and prints labels only |
//! | a service account is granted a vault as `--vault <name>:read_items`, an ITEM permission | documented | the health check lists items, because the vault RECORD is a different object and a login can be allowed one and refused the other |
//! | the vendor writes errors as `[ERROR] <date> <time> <message>` on stderr | measured | the timestamp is stripped before a message is quoted |
//!
//! # The mechanism, and why it is the same one twice over
//!
//! `op read` and `op item get` print plaintext to stdout, so they are the
//! verbs the hook pack refuses and the verbs this adapter never spells. `op run
//! -- <cmd>` prints nothing: it resolves every `op://` reference in its
//! environment and execs the command with the values in place. So a lookup sets
//! ONE variable, [`PROBE_VAR`], to one reference and runs `printenv` under it.
//! The value goes into a pipe this process owns, into a [`Secret`] that
//! zeroizes on drop, and out again only into the real child's environment —
//! masked on the way back. That is the Infisical adapter's shape and the Proton
//! adapter's shape, and it is chosen here for the reasons written there rather
//! than repeated.
//!
//! # Addressing: titles in the config, ids resolved fresh
//!
//! The vendor accepts a title or an id in a reference, and refuses a title two
//! items share. This adapter does not hand it a title. It lists the vault first
//! — `op item list --vault <vault> --format json --include-archive`, memoised
//! for one run — and builds the reference from the **id** of the one live item
//! whose title (or id) matches exactly. Three things that buys, each stated:
//!
//! - **An absent title is an absence.** `Ok(None)`, so `doctor` says the item
//!   is not in the vault rather than quoting a vendor error that says the same
//!   thing less clearly — and a name nobody declared costs a listing, never a
//!   read.
//! - **An archived item never resolves.** The vendor still resolves a reference
//!   to one (documented), which would hand a child a value its owner put away.
//!   The rule is an allowlist on "no `state` at all", so a state this build has
//!   never heard of fails closed.
//! - **Two live items with one title are refused, never picked.** The error
//!   names both ids, and an id goes in `item` exactly as a title does.
//!
//! The listing is reused while it is younger than
//! [`crate::config::OnePasswordConfig::listing_ttl_ms`], for the reason the
//! Proton adapter gives: the listing IS the archive rule, and a listing kept
//! forever keeps resolving an item archived after it was taken.
//!
//! # The environment is cleared, and the reasons are inherited
//!
//! The probe runs with `env_clear()` and exactly [`FORWARDED_EXACT`] plus every
//! `OP_*` variable handed back in. Two adapters already paid for this lesson:
//! `printenv` cannot tell a variable the vendor injected from one this process
//! carried, and `op run` resolves every reference it finds in the whole
//! environment, so an unrelated `SOMETHING=op://…` in the caller's shell would
//! cost a read nobody asked for and fail the probe with a message about a
//! variable that has nothing to do with the name.
//!
//! **Clearing closes the first and only most of the second**, and the gap is
//! the prefix: `OP_*` is handed back in by name, so an `OP_ANYTHING=op://…`
//! walked straight through the clear and would be resolved like any other
//! reference. Names cannot decide this — the prefix has to stay wide enough for
//! `OP_SESSION_<account>`, whose spelling depends on the account — so the
//! VALUE decides instead: a forwarded variable holding a reference is dropped.
//! That is [`crate::store::proton::remove_ambient_references`]'s rule, arrived
//! at there for this exact hazard, and no login variable's value is an `op://`
//! reference, so nothing that authenticates is filtered by it.
//!
//! Clearing is safe here in a way it was not for Proton: measured, `op`
//! locates its accounts with `HOME` alone, and it keeps its login in the
//! desktop app or in the system keyring rather than in a session store it
//! rewrites on every call.
//!
//! What the value rule does not decide is WHICH SERVER an ambient `OP_*`
//! points the vendor at:
//!
//! ```text
//! debt: an ambient `OP_CONNECT_HOST` / `OP_CONNECT_TOKEN` is forwarded, and
//!       it selects which server answers — the Proton adapter's
//!       `PROTON_PASS_KEY_PROVIDER` hazard, one vendor over.
//!       Ceiling: session-only. On a session the caller owns that environment
//!       already and gains nothing; a daemon's environment is launchd's, and
//!       no client can write it. So this widens no boundary today.
//!       Upgrade trigger: a host that runs `keyless` under an environment the
//!       requester can set and the caller cannot audit — a CI runner, a shared
//!       agent — or the vendor gaining an `OP_*` that redirects a read without
//!       an `op://` in its value. Then the prefix becomes an exact allowlist
//!       plus `OP_SESSION_`, which needs a signed-in `op` to enumerate and
//!       cannot be written blind.
//! ```
//!
//! # What this adapter never touches
//!
//! No token file, no keyring item, no app-integration socket of its own. The
//! login belongs to `op`, is inherited by spawning it, and there is no config
//! field in which one would fit. A daemon has no login to inherit and is handed
//! a service account instead — read per lookup out of a mode-`0600` file on its
//! own side of the boundary, never held, and never written anywhere by this
//! crate. See [`ServiceAccount`].
//!
//! # No telemetry flag, because the CLI has none to switch off
//!
//! `op --help` lists no telemetry option and the binary carries no `telemetry`
//! string, so there is nothing here that corresponds to the Infisical
//! adapter's `--telemetry=false`. What the CLI does do is check for updates and
//! print a notice about one; that goes to stderr and is never read as a value.

mod commands;
mod discover;
mod environment;
mod failure;
mod item_view;
mod listing;
mod resolve;
mod routing;
mod service_account;
mod store;

#[cfg(test)]
mod tests;

pub use environment::FORWARDED_EXACT;
pub use environment::FORWARDED_PREFIX;
pub use environment::PROBE_VAR;
pub use environment::REFERENCE_SCHEME;
pub use environment::SERVICE_ACCOUNT_TOKEN;
pub use routing::Address;
pub use routing::Routing;
pub use service_account::ServiceAccount;
pub use store::OnePasswordStore;

#[cfg(doc)]
use crate::secret::Secret;

/// This backend's id, as it appears in a `store` pin and in every message.
pub const STORE_ID: &str = "onepassword";
