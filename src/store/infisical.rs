//! Infisical, via the one verb of its CLI that does not print a value.
//!
//! # The problem this adapter exists to solve
//!
//! Infisical's CLI has three verbs that yield a secret — `infisical secrets`,
//! `infisical secrets get NAME` and `infisical export` — and **all three write
//! plaintext to stdout**. In an agent session stdout is the transcript, so all
//! three are exactly the disclosure `keyless` exists to prevent, and all three
//! are the right thing for an agent harness to deny outright.
//!
//! The fourth verb, `infisical run --env=<env> --path=<path> -- <cmd>`, prints
//! nothing. It fetches the secrets, adds them to a child process's environment,
//! and execs. That is the only mechanism this adapter is allowed to use, and it
//! has a consequence worth stating plainly: **it hands back a process, not a
//! value.**
//!
//! # Two ways to build on a verb that yields no value
//!
//! **Nesting** — `keyless run` spawns `infisical run`, which spawns the user's
//! command. The plaintext never enters this process at all, which sounds like
//! the safer answer. Measured against what it actually costs, it is not:
//!
//! - **Masking dies.** `keyless` cannot redact a value it has never seen, and
//!   Infisical has no masking of its own. Every Infisical-backed secret would
//!   lose the one protection this tool's own README leads with.
//! - **The child gets everything.** `infisical run` injects every secret at the
//!   path, not the ones that were asked for, which in a real project is
//!   hundreds of names reaching a child that asked for one.
//! - **`INJECTED` becomes a lie.** Measured 2026-08-06 with CLI 0.43.114: a
//!   `run` against an environment and path that hold nothing at all exits **0**
//!   and reports `Injecting 0 Infisical secrets`. Under nesting `keyless` sees
//!   a clean exit, reports `INJECTED`, and the child has nothing. The state
//!   would be a guess dressed as a fact, and `DEGRADED` — the whole point of
//!   naming what did not resolve — would be unimplementable.
//! - **Three processes and a pty problem.** The child `keyless` supervises
//!   would be `infisical`, not the user's command, so signals, window resizes
//!   and the exit code all travel one layer further than the terminal code
//!   here was written for.
//!
//! **Probing** — what this adapter does. Run `infisical run` with the smallest
//! possible child: `printenv NAME`, which writes one variable to stdout and
//! exits. `keyless` captures that, wraps it in [`Secret`](crate::secret::Secret), and from there the
//! path is identical to the keychain adapter's. One name in, one value out.
//!
//! This is not a way around the policy; it is the policy's own mechanism. The
//! denied verbs are denied because they print a value **into the session**. Here
//! the value goes into a pipe this process owns, into a type that zeroizes on
//! drop, and out again only into the child's environment — masked on the way
//! back. `security -w` has exactly the same shape and is what the keychain
//! adapter has always done.
//!
//! What probing costs, stated rather than implied:
//!
//! - **One `infisical run` per name.** Each is a process spawn and a network
//!   round trip. Ten names is ten fetches, and the timeout is per lookup.
//! - **The plaintext enters this process.** Nesting would have avoided that.
//!   It buys masking, exact narrowing and an honest `DEGRADED`, and the
//!   residency is the same one the keychain path already accepts.
//! - **`infisical` still holds every secret at the path in its own memory.**
//!   Narrowing is about what reaches the user's command, not about what the
//!   vendor's CLI loads.
//!
//! # Measured, not assumed
//!
//! Against `infisical` 0.43.114 on 2026-08-06:
//!
//! | Observation | Consequence here |
//! |---|---|
//! | stdout of a `run` is byte-for-byte the child's stdout | the probe can be read directly |
//! | `--silent` suppresses tip/info lines | passed on every call |
//! | logs default to stderr, and `LOG_DESTINATION=stdout` moves them to stdout | `--log-destination=stderr` is passed explicitly, so a stray environment variable cannot poison the probe |
//! | `--telemetry` defaults to **true** | `--telemetry=false` is passed on every call; see below |
//! | a child exiting non-zero yields `failed to wait for command termination: exit status N` on stderr | tells "the variable is unset" apart from "Infisical itself failed" |
//! | Infisical's own failure yields its own message and empty stdout | reported as a backend error, with that message |
//!
//! # Telemetry
//!
//! `keyless` promises it makes no network call the user did not ask for. The
//! Infisical CLI's telemetry defaults to on, so an adapter that shelled out
//! with default flags would break that promise transitively — `keyless` would
//! be the reason a report left the machine. `--telemetry=false` is therefore
//! not configurable here: it is passed on every invocation this adapter makes.
//! It says nothing about what the user's own `infisical` runs do.
//!
//! # What this adapter never touches
//!
//! **The vendor's login, wherever the vendor keeps it.** Measured against
//! 0.43.124: it is an item in the system keyring, not a file — `infisical vault`
//! is the verb that chooses where — and the state directory beside it holds
//! project settings, an update check and an encrypted backup cache, none of
//! which this adapter opens either.
//!
//! Where it lives is the vendor's business precisely because nothing here reads
//! it. A session's login is inherited by spawning the CLI as the session's own
//! uid; there is no code path that opens the vendor's state and no config field
//! in which a token would fit.
//!
//! A daemon has no such login to inherit — a keyring item belongs to the uid
//! that unlocked it — so it hands the vendor a machine identity instead, read at
//! spawn time out of a store on its own side of the boundary. That is still not
//! a token in a config file: see [`VendorCredentials`], which names an entry and
//! never holds a value.
//!
//! # There is no default environment, and that is the point
//!
//! `--env` is mandatory on the vendor's CLI. It has no default, because an
//! environment in Infisical is the tenancy boundary: `prod` and `staging` hold
//! the same key names with different real values.
//!
//! An earlier build of this adapter defaulted the environment in its own config,
//! and the cost was measured rather than imagined. With `stores.default` set to
//! `infisical` and that default set to `prod`, **every name a caller invented
//! resolved against production** — including one declared in no config at all,
//! which came back with a real value, exit 0, and nothing on stderr. A caller
//! asking for `DATABASE_URL` while meaning staging got production and the
//! command succeeded.
//!
//! So the environment now comes from exactly two places, most specific first:
//!
//! 1. the name's own `env` in `secrets`;
//! 2. `keyless run --env <slug>`, which covers every name in that invocation
//!    that declares none.
//!
//! Neither, and **the lookup does not happen**. Nothing is spawned, no network
//! call is made, and the name is reported unresolved with the sentence in
//! [`missing_env_detail`]. That is a degrade, not a refusal: `run` still spawns
//! the child with an unmodified environment and still forwards its exit code.
//!
//! `path` is deliberately not treated the same way — see
//! [`crate::config::InfisicalConfig::path`] for the asymmetry.
//!
//! # Listing what a coordinate holds, on a CLI with no listing verb
//!
//! [`Discover`](crate::store::discover::Discover) is implemented on the same one verb. `infisical run` puts every
//! secret at a coordinate into a child's environment, so the child knows their
//! NAMES — and `keyless` is the child. It runs itself as
//! `keyless __names`, which writes the names of its own environment and never a
//! value; see [`crate::store::envnames`] for why a value cannot be smuggled out
//! as a name through that path.
//!
//! Two consequences of taking a listing from an environment rather than from a
//! vendor's listing verb, both stated rather than implied:
//!
//! - **The child's environment is cleared before the vendor runs**, down to
//!   [`FORWARDED_EXACT`] plus `INFISICAL_*`. Without that, every variable this
//!   process happens to carry would appear in the listing as though the store
//!   held it.
//! - **A secret whose name is one of those forwarded ones is not listed.** An
//!   inherited `PATH` and a secret called `PATH` arrive as one entry, and
//!   nothing in the environment says which wrote it. The forwarded set is
//!   deliberately tiny and fixed so the blind spot is nameable.
//!
//! # The lookup is cleared too, and that is not decoration
//!
//! [`InfisicalStore::resolve`](InfisicalStore#method.resolve) runs the vendor with the SAME cleared
//! environment, for a reason measured rather than argued. The probe's child is
//! `printenv KEY`, and `printenv` cannot tell a variable the vendor injected
//! from one this process already carried. So a probe that inherited the
//! environment answered from that environment: with a config declaring `X`
//! against Infisical, `X` exported in the calling shell, and a store holding
//! **nothing at all**, `keyless doctor --probe` printed
//! `✔ X proven — read back from infisical`. That is the exact false green this
//! tool exists to refuse, and it was not confined to the nine forwarded names —
//! it applied to every name. A `run` on the same evidence said nothing at all,
//! which is how this tool spells success, and wrote an `INJECTED` row naming
//! that store into the audit log — so the wrong answer was durable rather than
//! merely printed.
//!
//! Clearing makes the lookup exact for every name that is NOT forwarded: the
//! store holds it, or `printenv` exits 1 and the name is unresolved. For a name
//! that IS forwarded the variable must still be handed in — the vendor needs
//! `HOME` and `PATH` to run at all — so [`InfisicalStore::resolve`](InfisicalStore#method.resolve) compares the
//! value it reads back against the exact bytes it forwarded and refuses to
//! return its own environment as a credential. Three outcomes, all stated:
//!
//! | Read back | Meaning | What happens |
//! |---|---|---|
//! | differs from what was forwarded | only the vendor could have written it | resolved |
//! | identical to what was forwarded | the store holds nothing, or holds that same value | reported, never returned |
//! | `printenv` exits 1 | the variable is unset in the child | unresolved, as for any name |
//!
//! **Whether the vendor's injection outranks a forwarded variable of the same
//! name is the vendor's own behaviour, and this crate asserts nothing about
//! it.** It does not need to: the comparison is correct under either
//! precedence. That is the whole reason it is a comparison rather than a rule.
//!
//! # Why not the vendor's own listing verbs, and why not its REST API
//!
//! `infisical secrets` and `infisical export` print values, and `--silent`
//! does not suppress them — measured. Building on them would mean stripping
//! values off text, and a value containing a newline produces a following line
//! with no `=` in it, which a stripper passes through as though it were a key.
//! Being *nearly* safe is how this class of bug ships.
//!
//! The REST API returns JSON, where a typed `secretKey` field could not carry a
//! fragment of a value — but reaching it needs a credential to be held and
//! spoken, and this adapter never holds one: it spawns the vendor's CLI, which
//! either has its own login or is handed a machine identity it reads out of its
//! environment. Neither is a value this crate parses, stores, or has a config
//! field for. An HTTP client would also be the first
//! network stack in a crate whose whole dependency list is five crates and
//! whose auditability is the product. So the API is the wrong trade here, not
//! an unexamined one.

mod commands;
mod credentials;
mod environment;
mod failure;
mod listing;
mod login;
mod routing;
mod store;

#[cfg(test)]
mod tests;

pub use credentials::ACCESS_TOKEN;
pub use credentials::IDENTITY_CLIENT_ID;
pub use credentials::IDENTITY_CLIENT_SECRET;
pub use credentials::VendorCredentials;
pub use environment::FORWARDED_EXACT;
pub use environment::FORWARDED_PREFIX;
pub use listing::Location;
pub use listing::NAMES_VERB;
pub use routing::NO_ENV;
pub use routing::Route;
pub use routing::Routing;
pub use store::InfisicalStore;

/// This backend's id, as it appears in a `store` pin and in every message.
///
/// A constant because `ls` has to ask "is this name an Infisical name?" to know
/// whether it has an environment to show, and a second spelling of the string
/// would drift into a listing that quietly stopped answering that question.
pub const STORE_ID: &str = "infisical";
