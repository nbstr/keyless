//! Writing into the macOS Keychain, via `security add-generic-password`.
//!
//! The reader beside it in [`super`] explains why this backend shells out to
//! `security` rather than linking the Security framework.

use std::process::Command;

use zeroize::Zeroize;

use super::KeychainStore;
use crate::config::{Config, SecretRoute};
use crate::secret::Secret;
use crate::store::Store;
use crate::store::exec::{capture_with_input, first_line};
use crate::store::manage::{Manage, ManageError, Stored};
use std::path::PathBuf;

/// Writes generic passwords into the keychain, on stdin.
///
/// # The value is never an argument, and this is why that took work
///
/// `security add-generic-password -w <VALUE>` exists and is not used: an argument
/// is readable from the process table for as long as the child lives, which is
/// the CLI-flag shape this tool exists to remove.
///
/// `-w` with **no** argument prompts `password data for new item:` and then
/// `retype password for new item:`. `security` reads those answers from the
/// **controlling terminal** whenever the process has one, and from **stdin** only
/// when it has none — a piped stdin does not change that. So the child is started
/// in a session of its own, which has no controlling terminal (see
/// [`detach_from_terminal`]), and the value is written to its stdin twice and
/// never appears in an argument list.
///
/// Without the detach, `keyless put` typed at a terminal gets two extra prompts
/// from `security` after its own, the piped value is ignored, and two presses of
/// Enter store an EMPTY item with exit 0 and nothing on stderr. Reproduced under
/// `script -q /dev/null keyless put --store keychain NAME`; a run with no
/// terminal at all never shows it, which is why a test harness cannot see it. A single line makes the retype read end
/// of input, the two disagree, and — this is the part worth knowing —
/// `security` then prompts again, accepts two empty answers and **exits 0 having
/// stored an empty value**. A write that reports success and stores nothing is
/// exactly the failure this adapter has to not have, which is why the payload is
/// `value \n value \n` and why an embedded newline is refused below rather than
/// silently splitting the value in half.
///
/// # Reader and manager are the same identity here, and that is stated not hidden
///
/// Proton Pass has two tokens; the login keychain has one owner. Every process
/// running as this uid can already read and write it with `security`, so there is
/// no second identity to act as and nothing this type could enforce. It is
/// therefore not gated behind a `manager` block: a gate that protects nothing
/// teaches a reader that the other one protects nothing either.
pub struct KeychainManager {
    binary: PathBuf,
    default_service: String,
    keychain: Option<PathBuf>,
    timeout: std::time::Duration,
}

impl KeychainManager {
    /// Build from a parsed config.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        KeychainManager {
            binary: config.stores.keychain.binary.to_path_buf(),
            default_service: config.stores.keychain.service.clone(),
            keychain: None,
            timeout: std::time::Duration::from_secs(30),
        }
    }

    /// Write into one specific keychain file rather than the default.
    #[must_use]
    pub fn in_keychain(mut self, keychain: Option<PathBuf>) -> Self {
        self.keychain = keychain;
        self
    }

    /// Build the `add-generic-password` invocation.
    ///
    /// `-U` updates an existing item rather than failing, which is what makes this
    /// backend able to rotate a value where Proton's `item create` cannot. `-w`
    /// carries **no argument**; see the type documentation.
    fn add_command(&self, service: &str, account: &str) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .arg("add-generic-password")
            .arg("-s")
            .arg(service)
            .arg("-a")
            .arg(account)
            // Update in place instead of refusing, so this verb can rotate.
            .arg("-U")
            // No value: `security` asks for it twice on stdin.
            .arg("-w");
        if let Some(keychain) = &self.keychain {
            command.arg(keychain);
        }
        detach_from_terminal(&mut command);
        command
    }

    /// Read the item back and refuse unless it holds exactly what was written.
    ///
    /// `security` exits 0 for a write that stored an empty value — after a
    /// confirmation mismatch, and after answering its prompts from a terminal
    /// instead of from the stdin it was fed. Its exit status is therefore not
    /// evidence that the value landed; the item itself is.
    ///
    /// The read-back holds the plaintext once more, as a [`Secret`] that is
    /// zeroized when it drops at the end of this function.
    fn verify_written(
        &self,
        service: &str,
        account: &str,
        value: &Secret,
    ) -> Result<(), ManageError> {
        let reader = KeychainStore::new(self.binary.clone(), service.to_owned())
            .in_keychain(self.keychain.clone())
            .with_timeout(self.timeout);
        let unwritten = |why: String| ManageError::Backend {
            store: self.id().to_owned(),
            detail: format!(
                "`security` reported the write of {service}/{account} as done, but {why}; \
                 write it again"
            ),
        };
        match reader.resolve(account) {
            Ok(Some(stored)) if stored.expose() == value.expose() => Ok(()),
            Ok(Some(_)) => Err(unwritten(
                "reading it back returned a different value".to_owned(),
            )),
            Ok(None) => Err(unwritten("reading it back found no item".to_owned())),
            Err(error) => Err(unwritten(format!("reading it back failed: {error}"))),
        }
    }
}

/// Start `command`'s child in a new session, which has no controlling terminal.
///
/// `security` takes a password from `/dev/tty` whenever it can open one, and
/// falls back to stdin only when it cannot. A process in a session with no
/// controlling terminal cannot, so this is what makes the value on stdin the
/// value that is stored. See [`KeychainManager`].
fn detach_from_terminal(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure calls only `setsid`, which is async-signal-safe and
    // allocates nothing — the whole of `pre_exec`'s contract. A freshly forked
    // child is never a process-group leader, so `setsid` cannot fail with EPERM
    // here; if it fails anyway the spawn fails rather than prompting.
    unsafe {
        command.pre_exec(|| {
            nix::unistd::setsid()
                .map(|_| ())
                .map_err(std::io::Error::from)
        });
    }
}

impl Manage for KeychainManager {
    fn id(&self) -> &str {
        "keychain"
    }

    /// Named as it is because it is the truth: there is one keychain identity and
    /// every session already has it.
    fn identity(&self) -> String {
        "keychain (this user, no separate manager exists)".to_owned()
    }

    fn store(
        &self,
        name: &str,
        route: &SecretRoute,
        value: &Secret,
    ) -> Result<Stored, ManageError> {
        let service = route
            .service
            .clone()
            .unwrap_or_else(|| self.default_service.clone());
        let account = route.account.clone().unwrap_or_else(|| name.to_owned());

        if value.is_empty() {
            return Err(ManageError::Value {
                store: self.id().to_owned(),
                detail: "the value is empty, and the resolver treats an empty keychain item as a \
                         misconfiguration rather than a credential"
                    .to_owned(),
            });
        }

        // Refused rather than mangled. `security` reads the value as one line and
        // asks for it twice, so a value containing a newline would be stored as
        // its first line — a credential silently cut in half, which fails later
        // and somewhere else.
        if value.expose().contains('\n') || value.expose().contains('\r') {
            return Err(ManageError::Value {
                store: self.id().to_owned(),
                detail: "it contains a line break, and `security` reads a password as a single \
                         line; storing it would keep only the first line. Put a multi-line \
                         credential in a store that takes it whole"
                    .to_owned(),
            });
        }

        // Twice, because `security` asks twice and a mismatch stores nothing while
        // still exiting 0. See the type documentation.
        let mut payload = Vec::with_capacity(value.len() * 2 + 2);
        payload.extend_from_slice(value.expose().as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(value.expose().as_bytes());
        payload.push(b'\n');

        let captured =
            capture_with_input(self.add_command(&service, &account), self.timeout, &payload);
        payload.zeroize();
        let captured = captured.map_err(|error| ManageError::Unavailable {
            store: self.id().to_owned(),
            detail: format!("{} {error}", self.binary.display()),
        })?;

        if !captured.status.success() {
            return Err(ManageError::Backend {
                store: self.id().to_owned(),
                detail: first_line(&captured.stderr),
            });
        }

        // `security` exits 0 for a mismatch that stored nothing, so the one thing
        // that proves the write landed is its own prompt count — and it does not
        // report one. What it does report on a mismatch is `passwords don't
        // match`, on stderr, before asking again. Refusing on that is the only
        // signal available.
        let complaint = String::from_utf8_lossy(&captured.stderr).to_ascii_lowercase();
        if complaint.contains("don't match") || complaint.contains("do not match") {
            return Err(ManageError::Backend {
                store: self.id().to_owned(),
                detail: "`security` read the two confirmations as different, so the item may hold \
                         an empty value; check it and write it again"
                    .to_owned(),
            });
        }

        self.verify_written(&service, &account, value)?;

        Ok(Stored {
            location: format!("keychain {service}/{account}"),
        })
    }
}

#[cfg(test)]
mod tests;
