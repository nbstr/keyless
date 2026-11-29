//! The one file this adapter writes: the `--env-file` a probe hands `pass-cli`.
//!
//! # Why it is a file at all
//!
//! `pass-cli run` takes the reference to resolve from `--env-file <path>` and
//! opens that path itself, in the child. So the file has to exist under its name
//! for as long as the child may still open it, and it cannot be unlinked right
//! after it is written the way a file this process alone reads could be.
//!
//! # The incident this module's shape answers
//!
//! The name used to be `keyless-probe-<pid>-<sequence>.env`, created with
//! `O_EXCL` and removed by `Drop`. A caller that kills `keyless` on a timeout —
//! two hooks on the machine this was measured on do, after 6 s and 20 s —
//! skips the `Drop`, so the file stays. A later `keyless` that the OS gives the
//! same pid counts its sequence from 0 again, meets that file, and fails the
//! lookup with `cannot write a probe env file: File exists (os error 17)`.
//! Measured: 2,973 leftovers, accruing at about 150 an hour, and about 3% of
//! lookups degraded by them.
//!
//! Three mechanisms now, each covering what the one before cannot:
//!
//! 1. **The name cannot collide.** It carries a per-process random nonce, and a
//!    name that exists anyway is retried under a fresh one rather than failed —
//!    so a leftover, from any build, costs nothing. See [`TempEnvFile::create`].
//! 2. **A terminating signal waits for the `Drop`.** `SIGTERM`, `SIGINT`,
//!    `SIGHUP` and `SIGQUIT` are held off while lookups run, so the file is
//!    removed before the signal takes effect. That lives with the callers that
//!    run lookups, in [`crate::termination`], because it has to be in force in
//!    every thread that could receive the signal.
//! 3. **`SIGKILL` cannot be held off by anything**, and it is exactly what a
//!    Python `subprocess.run(..., timeout=...)` sends. So the first probe in a
//!    process removes the files earlier processes left behind: see
//!    [`sweep_orphans`]. A killed process's file outlives it until the next
//!    lookup on the machine, and no longer.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::commands::PROBE_VAR;

/// Every probe file's name starts with this, then the creating pid and a `-`.
fn prefix() -> String {
    format!("{}-probe-", crate::NAME)
}

/// The suffix every probe file's name ends with.
const SUFFIX: &str = ".env";

/// How many names [`TempEnvFile::create`] tries before giving up.
///
/// The nonce is 64 random bits, so a second attempt is already a measurement of
/// something other than chance — a directory where `create_new` misreports, say.
/// Eight bounds that case instead of looping on it.
const CREATE_ATTEMPTS: u32 = 8;

/// How old a dead process's probe file must be before [`sweep_orphans`] removes
/// it: ten times the longest deadline a lookup can be configured with.
///
/// The pid check alone would do on one machine. The age is for a temp
/// directory SHARED across pid namespaces — two containers mounting one
/// `/tmp` — where a pid that is dead here can be a live `keyless` there, part
/// way through a probe. No probe file lives longer than one lookup, so a file
/// this old belongs to nobody in any namespace.
const ORPHAN_AGE: Duration = Duration::from_millis(crate::config::MAX_TIMEOUT_MS * 10);

/// Distinguishes the probes of one process, so two concurrent lookups never
/// draw the same nonce input.
static PROBE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Whether this process has swept the temp directory yet. Once is enough:
/// orphans come from processes that already died, and the next process sweeps
/// the ones that die after this one started.
static SWEPT: Once = Once::new();

/// Deletes the env file it names, on every exit path including a panic.
#[derive(Debug)]
pub(super) struct TempEnvFile {
    pub(super) path: PathBuf,
}

impl TempEnvFile {
    /// Write `KEYLESS_PROBE=<reference>` to a fresh 0600 file in `directory`.
    ///
    /// The contents are a reference — vault, item and field names — never a
    /// value. It is still written 0600, because those names describe where a
    /// credential lives and a directory shared with every other process on the
    /// machine is no place to publish that.
    ///
    /// The name is `keyless-probe-<pid>-<nonce>.env`. The pid is what lets
    /// [`sweep_orphans`] tell a dead process's file from a live one; the nonce
    /// is what stops a reused pid from meeting its predecessor's file. A name
    /// that exists anyway is retried rather than failed, because `O_EXCL` on a
    /// name nobody chose is a statement about some other process, never about
    /// this lookup.
    pub(super) fn create(directory: &Path, reference: &str) -> io::Result<Self> {
        SWEPT.call_once(|| sweep_orphans(directory, SystemTime::now()));

        let body = format!("{PROBE_VAR}={reference}\n");
        let mut last = None;
        for attempt in 0..CREATE_ATTEMPTS {
            let path = directory.join(format!(
                "{}{}-{:016x}{SUFFIX}",
                prefix(),
                std::process::id(),
                nonce(attempt)
            ));
            match open_new(&path) {
                Ok(mut file) => {
                    // The guard exists before the first byte is written, so a
                    // failed write removes the file instead of leaving it.
                    let created = TempEnvFile { path };
                    file.write_all(body.as_bytes())?;
                    return Ok(created);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists)))
    }
}

impl Drop for TempEnvFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Create `path`, failing if anything is already there.
fn open_new(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Created with the mode rather than chmod'd after: between a create
        // and a chmod there is a window in which the file is world-readable.
        options.mode(0o600);
    }
    options.open(path)
}

/// 64 bits nobody can predict from the pid, for one name.
///
/// `RandomState` is seeded from the OS's randomness once per process, so two
/// processes that share a pid draw unrelated nonces; the sequence and the clock
/// make two draws within one process differ. This is uniqueness, not secrecy —
/// the name protects nothing — so it needs no failure mode, which reading
/// `/dev/urandom` per probe would add to every lookup.
fn nonce(attempt: u32) -> u64 {
    use std::hash::{BuildHasher, RandomState};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    RandomState::new().hash_one((PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed), attempt, now))
}

/// Remove the probe files of processes that died without removing their own.
///
/// A file is removed only when all three hold, and is otherwise left exactly as
/// it was:
///
/// - its name is a probe file's — `keyless-probe-<pid>-….env` — and it is a
///   regular file, not a link or a directory;
/// - `<pid>` is not this process, and is not running: `kill(pid, 0)` answers
///   `ESRCH`. `EPERM` means a live process of another user, and is left alone;
/// - it was last modified longer ago than [`ORPHAN_AGE`].
///
/// Both name forms match — the nonce form and the `<pid>-<sequence>` form older
/// builds wrote — so the leftovers that caused the incident are cleared too.
///
/// Best effort, silently: nothing here can fail a lookup. A directory that
/// cannot be listed, or a file another user owns in a shared sticky `/tmp`, is
/// skipped.
pub(super) fn sweep_orphans(directory: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let own = std::process::id();
    let prefix = prefix();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| creator(name, &prefix)) else {
            continue;
        };
        if pid == own || is_running(pid) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        let old_enough = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > ORPHAN_AGE);
        if metadata.is_file() && old_enough {
            let _ = fs::remove_file(&path);
        }
    }
}

/// The pid a probe file's name says created it, or `None` for any other name.
fn creator(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?.strip_suffix(SUFFIX)?;
    let (pid, tail) = rest.split_once('-')?;
    if tail.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Above 1: `kill(0, …)` asks about this process GROUP and `kill(1, …)` about
    // init, neither of which is a statement about who wrote the file.
    pid.parse().ok().filter(|pid| *pid > 1)
}

/// Whether `pid` names a process that exists, as far as this process can tell.
///
/// Anything but a definite `ESRCH` counts as running: a sweep that keeps a
/// file it could have removed costs a file, and one that removes a live
/// process's file costs that process its lookup.
fn is_running(pid: u32) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    let Ok(raw) = i32::try_from(pid) else {
        return true;
    };
    !matches!(kill(Pid::from_raw(raw), None), Err(Errno::ESRCH))
}
