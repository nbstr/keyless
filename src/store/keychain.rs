//! macOS Keychain, via the `security` command-line tool.
//!
//! Shelling out rather than linking the Security framework, on purpose: the
//! `security` binary is present on every macOS install, needs no `unsafe`, no
//! FFI and no build-time SDK, and the keychain access prompt it triggers is the
//! one the user already recognises. The cost is one process spawn per lookup,
//! which is irrelevant next to the process we are about to spawn anyway.
//!
//! Nothing is switched off on that child: `security` is Apple's own tool,
//! ships with the system, and offers neither a telemetry flag nor an update
//! check. Stated rather than left silent, because `store/mod.rs` says every
//! adapter that spawns a vendor answers this question in its own module doc.
//!
//! # The value's path through memory
//!
//! `security -w` writes the plaintext to its stdout. That buffer is read into a
//! `Vec<u8>`, handed to [`Secret::from_bytes`], and zeroized there. What cannot
//! be scrubbed is the copy the kernel held in the pipe and the copy the
//! `security` process itself had — those belong to processes we do not own.
//! Written down rather than implied: this reduces the plaintext's residency, it
//! does not eliminate it.

use std::path::PathBuf;
use std::process::Command;

use crate::config::Config;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::Store;
use crate::store::exec::{capture, first_line, strip_one_newline, unavailable};

mod manager;
pub use manager::KeychainManager;

/// `errSecItemNotFound`. `security` exits with this when the item is simply
/// absent, which is an answer rather than a failure.
const EXIT_ITEM_NOT_FOUND: i32 = 44;

/// Reads generic passwords out of the login keychain.
pub struct KeychainStore {
    binary: PathBuf,
    default_service: String,
    /// Which keychain file to search, when not the caller's default list.
    keychain: Option<PathBuf>,
    /// name -> (service, account) overrides taken from config.
    routes: std::collections::BTreeMap<String, (String, String)>,
    /// How long one lookup gets. See [`crate::store::exec::capture`].
    timeout: std::time::Duration,
}

impl KeychainStore {
    /// Construct with an explicit binary and default service.
    #[must_use]
    pub fn new(binary: PathBuf, default_service: String) -> Self {
        KeychainStore {
            binary,
            default_service,
            keychain: None,
            routes: std::collections::BTreeMap::new(),
            timeout: crate::config::bounded_timeout(crate::config::DEFAULT_TIMEOUT_MS),
        }
    }

    /// Use a different deadline than the default.
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Search one specific keychain file rather than the caller's default list.
    ///
    /// A launchd daemon has no login keychain and no GUI session, so its
    /// default search list is empty in practice and every lookup finds nothing
    /// — which is indistinguishable from the item being absent. Naming the file
    /// is what makes the daemon able to read a keychain at all.
    #[must_use]
    pub fn in_keychain(mut self, keychain: Option<PathBuf>) -> Self {
        self.keychain = keychain;
        self
    }

    /// Construct from a parsed config, including per-name service and account
    /// overrides.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let keychain = &config.stores.keychain;
        let routes = config
            .secrets
            .iter()
            .map(|(name, route)| {
                let service = route
                    .service
                    .clone()
                    .unwrap_or_else(|| keychain.service.clone());
                let account = route.account.clone().unwrap_or_else(|| name.clone());
                (name.clone(), (service, account))
            })
            .collect();
        KeychainStore {
            binary: keychain.binary.to_path_buf(),
            default_service: keychain.service.clone(),
            keychain: None,
            routes,
            timeout: crate::config::bounded_timeout(keychain.timeout_ms),
        }
    }

    /// The keychain coordinates for a name. An undeclared name looks itself up
    /// as the account under the default service.
    fn coordinates(&self, name: &str) -> (String, String) {
        self.routes
            .get(name)
            .cloned()
            .unwrap_or_else(|| (self.default_service.clone(), name.to_owned()))
    }

    fn unavailable(&self, detail: impl Into<String>) -> StoreError {
        StoreError::Unavailable {
            store: self.id().to_owned(),
            detail: detail.into(),
        }
    }

    fn backend(&self, detail: impl Into<String>) -> StoreError {
        StoreError::Backend {
            store: self.id().to_owned(),
            detail: detail.into(),
        }
    }
}

impl Store for KeychainStore {
    fn id(&self) -> &str {
        "keychain"
    }

    fn resolve(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        let (service, account) = self.coordinates(name);
        let mut command = Command::new(&self.binary);
        command
            .arg("find-generic-password")
            .arg("-s")
            .arg(&service)
            .arg("-a")
            .arg(&account)
            .arg("-w");
        // Trailing positional argument, which is how `security` names the
        // keychain to search.
        if let Some(keychain) = &self.keychain {
            command.arg(keychain);
        }
        // Through `capture` rather than `Command::output`, which waits forever
        // and reads without a bound. Both matter here and neither is theory: a
        // `security` that never answers wedges the terminal with no child and no
        // message, and a `security` that streams `/dev/zero` grows this process
        // until the kernel ends it. `binary` is a config field, so neither
        // requires a compromised system tool.
        let mut output = capture(command, self.timeout)
            .map_err(|error| unavailable(self.id(), &self.binary, &error))?;

        if !output.status.success() {
            if output.status.code() == Some(EXIT_ITEM_NOT_FOUND) {
                return Ok(None);
            }
            // stderr only. stdout is where the plaintext would be, so it is
            // never read on an error path.
            return Err(self.backend(first_line(&output.stderr)));
        }

        // Moved out rather than borrowed: `Captured::drop` zeroizes whatever is
        // still there, and the value is about to become a `Secret` that owns the
        // same duty.
        let mut bytes = std::mem::take(&mut output.stdout);
        strip_one_newline(&mut bytes);

        if bytes.is_empty() {
            return Err(self.backend(format!(
                "item {service}/{account} exists but its value is empty"
            )));
        }

        Secret::from_bytes(bytes)
            .map(Some)
            .ok_or_else(|| self.backend(format!("item {service}/{account} is not valid UTF-8")))
    }

    fn health(&self) -> Result<(), StoreError> {
        // The guard comes before the spawn, and it is a `stat` rather than a
        // process, because the failure it prevents is not an error — it is a
        // MODAL DIALOG. See `default_keychain_is_reachable`.
        self.default_keychain_is_reachable()?;

        // A search for an item that is not there. This is the whole fix: the
        // old check ran `security list-keychains`, which proves the binary
        // answered and touches no item, and then printed `ok` — so a locked
        // keychain and a working one were the same report. Measured with the
        // suite's own `Stub::Errors`, which exits 0 for `list-keychains` and 51
        // for every lookup: the store was reported healthy while every name
        // under it failed.
        //
        // `errSecItemNotFound` is the SUCCESS case here. It is what a keychain
        // says when the search reached the item database and the item is
        // genuinely absent, so it proves the whole read path — the binary, the
        // default keychain list, and the search itself — with no item touched,
        // no value read and no access prompt, because an item that does not
        // exist has no ACL to consult.
        //
        // No `-w` and no `-g`. Without them `security` prints ATTRIBUTES and
        // never a password, so there is no path by which this check can hold a
        // value; `stdout` is therefore never read here, on any branch.
        let mut command = Command::new(&self.binary);
        command
            .arg("find-generic-password")
            .arg("-s")
            .arg(&self.default_service)
            .arg(HEALTH_ACCOUNT);
        if let Some(keychain) = &self.keychain {
            command.arg(keychain);
        }
        let output = capture(command, self.timeout)
            .map_err(|error| unavailable(self.id(), &self.binary, &error))?;

        match output.status.code() {
            // The item is absent: the read path answered. Proven.
            Some(EXIT_ITEM_NOT_FOUND) => Ok(()),
            // Someone really has an item at the probe's coordinates. Still a
            // proof of the read path, and still no value read — this branch
            // does not look at stdout either.
            Some(0) => Ok(()),
            // Reached and refused: a locked keychain, a denied ACL, a keychain
            // that cannot be opened. `Backend`, so `doctor` paints it red and
            // sends the reader to the keychain rather than to an install.
            _ => Err(self.backend(first_line(&output.stderr))),
        }
    }
}

/// The account the health probe searches for, and deliberately never creates.
///
/// A sentinel rather than a real item, because the check must not WRITE. The
/// name is improbable enough that a collision is a curiosity rather than a bug —
/// and a collision is harmless anyway, since the probe reads no value either
/// way.
const HEALTH_ACCOUNT: &str = "keyless-health-probe-never-created";

impl KeychainStore {
    /// Refuse to spawn `security` when this HOME has no keychain to search.
    ///
    /// 🚨 **This is not politeness, it is the guard against a GUI dialog.** With
    /// `HOME` pointed at a directory holding no keychain, macOS cannot resolve a
    /// default keychain and the Security framework puts a MODAL window on the
    /// user's screen — one whose buttons include **Reset To Defaults**. That is
    /// what a cold start produces, from a command nobody thought could do
    /// anything but print.
    ///
    /// A `stat` cannot open a window. So the check is a filesystem test that
    /// runs BEFORE any process exists, and the report degrades to "not set up"
    /// with a sentence naming HOME — which is the true answer in that state
    /// anyway.
    ///
    /// It applies only to the stock `/usr/bin/security`. A config that points
    /// `binary` somewhere else is a stub or an unusual install, and its owner —
    /// not this guard — decides what reaching it means.
    fn default_keychain_is_reachable(&self) -> Result<(), StoreError> {
        if self.binary.as_path() != std::path::Path::new(STOCK_SECURITY) {
            return Ok(());
        }
        let Some(home) = crate::paths::home() else {
            return Err(self.unavailable(
                "HOME is not set, so there is no login keychain to search. \
                 The keychain backend needs a real home directory",
            ));
        };
        let keychains = home.join("Library").join("Keychains");
        if keychains.is_dir() {
            return Ok(());
        }
        Err(self.unavailable(format!(
            "{} does not exist, so this HOME has no login keychain. \
             `keyless` will not run `security` against it, because macOS answers \
             a missing default keychain with a modal dialog rather than an error",
            keychains.display()
        )))
    }
}

/// The stock macOS `security`, and the only binary the HOME guard applies to.
const STOCK_SECURITY: &str = "/usr/bin/security";

#[cfg(test)]
mod tests {
    use super::KeychainStore;
    use crate::config::Config;
    use crate::store::Store;
    use std::path::PathBuf;

    #[test]
    fn an_undeclared_name_uses_itself_as_the_account() {
        let store = KeychainStore::new(PathBuf::from("/usr/bin/security"), "keyless".to_owned());
        assert_eq!(
            store.coordinates("GITHUB_TOKEN"),
            ("keyless".to_owned(), "GITHUB_TOKEN".to_owned())
        );
    }

    #[test]
    fn config_overrides_service_and_account() {
        let config: Config = serde_json::from_str(
            r#"{"stores":{"keychain":{"service":"base"}},
                "secrets":{"A":{"account":"acct"},"B":{"service":"other"}}}"#,
        )
        .expect("valid config");
        let store = KeychainStore::from_config(&config);
        assert_eq!(
            store.coordinates("A"),
            ("base".to_owned(), "acct".to_owned())
        );
        assert_eq!(store.coordinates("B"), ("other".to_owned(), "B".to_owned()));
    }

    #[test]
    fn a_missing_binary_is_unavailable_not_a_panic() {
        let store = KeychainStore::new(
            PathBuf::from("/nonexistent/keyless-test/security"),
            "keyless".to_owned(),
        );
        let error = store
            .resolve("ANY")
            .expect_err("a missing binary must error");
        assert!(error.to_string().contains("unavailable"));
        assert!(store.health().is_err());
    }

    #[test]
    fn a_named_keychain_reaches_the_security_command_line() {
        // A daemon has no login keychain, so the file has to be named or every
        // lookup finds nothing and looks exactly like an absent item. The stub
        // echoes its final argument, so what comes back proves what was passed.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("keyless-kc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let stub = dir.join("security-echo-last");
        std::fs::write(
            &stub,
            "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\nprintf '%s\\n' \"$last\"\n",
        )
        .expect("write stub");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let store = KeychainStore::new(stub, "svc".to_owned())
            .in_keychain(Some(PathBuf::from("/daemon/owned.keychain-db")));
        let secret = store.resolve("ANY").expect("resolve").expect("a value");
        assert_eq!(secret.expose(), "/daemon/owned.keychain-db");

        // The negative control: with no keychain named, the last argument is
        // `-w`, so the assertion above is about the keychain and not about the
        // stub echoing something either way.
        let plain = KeychainStore::new(dir.join("security-echo-last"), "svc".to_owned());
        assert_eq!(
            plain
                .resolve("ANY")
                .expect("resolve")
                .expect("a value")
                .expose(),
            "-w"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
