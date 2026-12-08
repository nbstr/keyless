/// The variables forwarded into the cleared environment the vendor CLI runs in.
///
/// Everything else is dropped, so a variable this process happens to carry
/// cannot appear in a listing as though the store held it.
///
/// Each entry is here because the vendor needs it, and the list is short on
/// purpose: **a secret whose name is on this list cannot be told apart from the
/// forwarded variable and is not listed.** Keeping the list to the names nobody
/// stores as a credential is what keeps that blind spot nameable.
///
/// A LOOKUP of such a name is a different matter and is not blind: see
/// [`InfisicalStore::resolve`](super::InfisicalStore#method.resolve), which compares what it reads back against what
/// it forwarded, and reports the collision rather than returning either guess.
///
/// That comparison covers a second set of names this list does not contain: the
/// variables the adapter INJECTS rather than forwards. A daemon's minted
/// [`ACCESS_TOKEN`](super::ACCESS_TOKEN) is set on the child alone and is in no environment this
/// process could read, so a check that only consulted `std::env` was blind to
/// exactly the variable this file writes itself.
///
/// - `HOME` — where the CLI keeps its login, its instance domain and its cache.
///   Without it the lookup is unauthenticated.
/// - `PATH` — the binary defaults to the bare name `infisical`, so the spawn
///   itself needs it.
/// - `TMPDIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and the proxy variables — the
///   ordinary way a machine says how to reach the network at all.
///
/// `LOG_LEVEL`, `LOG_FORMAT` and `LOG_DESTINATION` are deliberately ABSENT.
/// The CLI reads all three from the environment, this adapter pins them on the
/// command line, and forwarding them would only let an ambient variable make
/// the vendor noisier on a stream this code reads.
pub const FORWARDED_EXACT: [&str; 9] = [
    "HOME",
    "PATH",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "no_proxy",
];

/// Every variable starting with this is forwarded too.
///
/// Machine-identity auth, a self-hosted domain and a service token all arrive
/// this way, and a listing that worked only for a browser login would be a
/// listing that worked only on a laptop.
pub const FORWARDED_PREFIX: &str = "INFISICAL_";

/// Whether a variable of this process is handed to the vendor CLI.
#[must_use]
pub(super) fn is_forwarded(name: &str) -> bool {
    FORWARDED_EXACT.contains(&name) || name.starts_with(FORWARDED_PREFIX)
}

/// This process's forwarded variables, name and value.
///
/// The listing's baseline, and the only thing a listing subtracts. It is what
/// this process ACTUALLY carries rather than what [`is_forwarded`] would allow:
/// on a machine with no proxy configured, `HTTPS_PROXY` is forwarded by nothing
/// and a secret of that name is a real secret.
pub(super) fn forwarded_vars() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    std::env::vars_os()
        .filter(|(name, _)| is_forwarded(&name.to_string_lossy()))
        .collect()
}

/// The value this process hands the vendor under `key`, if it hands one.
///
/// `None` covers both halves of "there is no collision": a key that is not
/// forwarded at all, and a forwarded NAME that this machine does not actually
/// set. The second is the same asymmetry [`forwarded_vars`] rests on — with no
/// proxy configured, a secret called `HTTPS_PROXY` is an ordinary secret.
pub(super) fn forwarded_value(key: &str) -> Option<std::ffi::OsString> {
    if is_forwarded(key) {
        std::env::var_os(key)
    } else {
        None
    }
}

/// Why a handed-in name's value cannot be attributed, and how to make it one.
///
/// Written by this crate rather than taken from a backend's stderr, like the
/// empty-value sentence beside it. It carries no value: the whole subject is
/// that the two candidate values are byte-identical, so naming either would
/// name both.
///
/// "Hand" covers both ways a variable gets into the child: forwarded out of
/// this process, and MINTED for it — the access token the daemon exchanges its
/// identity for is handed over by this process just as `PATH` is, and it is the
/// one this file writes itself.
pub(super) fn shadowed_detail(key: &str) -> String {
    format!(
        "`{key}` is one of the variables this process must hand the Infisical CLI for it to \
         run at all, and the value read back is byte-for-byte the one that was handed in. \
         Either the store holds no `{key}`, or it holds that same value — nothing in a child's \
         environment says which wrote it, so this is reported rather than guessed. Store the \
         secret under a key of its own and point at it with \"key\" under `secrets`."
    )
}
