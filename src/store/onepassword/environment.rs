/// The scheme the vendor treats as a secret reference wherever it finds one.
pub const REFERENCE_SCHEME: &str = "op://";

/// The variable the probe reads out of the child environment.
///
/// Fixed rather than derived from the secret's name, as in the Proton adapter:
/// the name is `keyless`'s, this is one probe's, and a fixed name that is never
/// forwarded means the value read back can only have come from the vendor.
pub const PROBE_VAR: &str = "KEYLESS_PROBE";

/// The variables forwarded into the cleared environment the vendor runs in.
///
/// The Infisical adapter's nine, which are the ordinary way a machine says
/// where home is, where binaries are and how to reach the network — plus
/// `XDG_CONFIG_HOME`, which the vendor documents as the parent of its config
/// directory on platforms that set it.
///
/// Short on purpose: nothing here is a name anybody stores a credential under,
/// and [`PROBE_VAR`] is deliberately not on it.
pub const FORWARDED_EXACT: [&str; 10] = [
    "HOME",
    "PATH",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "no_proxy",
    "XDG_CONFIG_HOME",
];

/// Every variable starting with this is forwarded too.
///
/// A service-account token, a Connect host and token, an `OP_SESSION_*` from a
/// plain `op signin`, and `OP_ACCOUNT` all arrive this way. Measured: these are
/// the sixteen `OP_*` names the 2.39.0 binary reads, and every one of them is a
/// login, a coordinate or a knob rather than a secret of the user's.
pub const FORWARDED_PREFIX: &str = "OP_";

/// The variable a service-account token travels in.
///
/// The identity that turns this store's vault allowlist into a boundary: a
/// service account is created with access to named vaults, and the vendor
/// refuses it everything else. It has no browser, no biometric and no keyring,
/// which is what makes it usable by a daemon.
pub const SERVICE_ACCOUNT_TOKEN: &str = "OP_SERVICE_ACCOUNT_TOKEN";

/// Whether a variable's NAME is one the vendor CLI is handed.
#[must_use]
pub(super) fn is_forwarded(name: &str) -> bool {
    FORWARDED_EXACT.contains(&name) || name.starts_with(FORWARDED_PREFIX)
}

/// Whether a value is something `op run` would go and resolve.
///
/// The half a name cannot decide. [`FORWARDED_PREFIX`] has to stay wide enough
/// for `OP_SESSION_<account>`, whose spelling depends on which account signed
/// in, so an `OP_ANYTHING=op://…` in the caller's shell passes the name rule —
/// and `op run` resolves every reference it finds in the whole environment,
/// which costs a read nobody asked for and fails the probe with a message
/// about a variable that has nothing to do with the name being looked up.
///
/// So the value decides. This is the Proton adapter's
/// [`crate::store::proton::remove_ambient_references`] rule, reached there for
/// this exact vendor behaviour, and it is safe to apply to the login variables
/// too: a token, a Connect host and an account shorthand are none of them an
/// `op://` reference, so nothing that authenticates is filtered out by it.
#[must_use]
fn carries_a_reference(value: &str) -> bool {
    value.contains(REFERENCE_SCHEME)
}

/// The subset of `environment` the vendor CLI is handed.
///
/// `environment` is a parameter rather than a call to [`std::env::vars_os`]
/// inside this function so the rule can be tested against a hand-written list:
/// mutating this process's environment would be `unsafe` in a suite that runs
/// on several threads. That leaves the WIRING untested from here, which is a
/// gap the Proton adapter names out loud — with its filter tested on its own,
/// deleting the call left the suite green — so the wiring is covered at the
/// binary boundary in `tests/cli.rs` instead, where a child process can be
/// given an environment of its own.
pub(super) fn forwarded_from<I>(environment: I) -> Vec<(std::ffi::OsString, std::ffi::OsString)>
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    environment
        .into_iter()
        .filter(|(name, value)| {
            is_forwarded(&name.to_string_lossy()) && !carries_a_reference(&value.to_string_lossy())
        })
        .collect()
}

/// This process's forwarded variables, name and value.
pub(super) fn forwarded_vars() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    forwarded_from(std::env::vars_os())
}
