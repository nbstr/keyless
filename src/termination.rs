//! Holding off a terminating signal while a store's cleanup is still owed.
//!
//! # What this is for
//!
//! A lookup can leave something on disk that only its `Drop` removes — the
//! Proton probe's `--env-file` is the one that exists today, see
//! `store::proton::probe_file`. A signal whose default action is to terminate
//! ends the process without running any `Drop`, so a `SIGTERM` from a caller's
//! timeout used to leave that file behind.
//!
//! [`defer`] blocks the four terminating signals a caller actually sends —
//! `SIGTERM`, `SIGINT`, `SIGHUP`, `SIGQUIT` — in the calling thread, and every
//! thread it spawns inherits the block. One that arrives meanwhile stays
//! PENDING. Dropping the guard restores the caller's mask, and POSIX delivers a
//! pending unblocked signal before `pthread_sigmask` returns: the process then
//! dies by that same signal, with its default action, exactly as it would have
//! — only after every cleanup in the lookups has run.
//!
//! # Why a mask and not a handler
//!
//! This crate has no signal handler, on purpose (`tty::relay` says why), and
//! this keeps it that way: nothing runs in async-signal context, and the signal
//! that ends the process is the caller's own signal with its own disposition.
//! A caller that ignored one still has it ignored; a caller that sent one still
//! sees the process killed by it. Nothing about what a run injects, degrades or
//! refuses can change, because the only thing that moves is WHEN the signal
//! lands.
//!
//! # Children are given the caller's mask back
//!
//! A signal mask survives `exec`, and the standard library does not reset it —
//! measured: a `/bin/sh` spawned under this guard ran `kill -TERM $$` and slept
//! on to exit 0. So a vendor CLI started inside the window would otherwise
//! ignore the `Ctrl-C` the terminal sends its whole process group, and a lookup
//! the user is trying to abandon would run out its deadline.
//! [`release_in_child`] undoes, in the child alone, exactly what [`defer`]
//! added; `store::exec::spawn_persistently`, the one place this crate creates a
//! process, applies it.
//!
//! # The ceiling
//!
//! debt: a signal is held for at most the rest of the lookups in flight, and
//!       lookups are bounded by their deadline, so `SIGTERM` can take up to one
//!       store deadline (10 s by default, 60 s at most) to take effect where it
//!       used to be immediate. A store whose child shares the terminal's process
//!       group ends at once on `Ctrl-C`; the daemon store has no such child and
//!       waits out its exchange.
//!       Upgrade trigger: a caller whose grace period between `SIGTERM` and
//!       `SIGKILL` is shorter than a store deadline, or a report of `Ctrl-C`
//!       lagging. The better shape is a `sigwait` thread, the idiom
//!       `tty::relay` already uses, that removes the owed files and re-raises
//!       at once.
//!
//! `SIGKILL` cannot be blocked by anything. The probe file's own module says
//! what covers it.

use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use nix::sys::signal::{SigSet, SigmaskHow, Signal, pthread_sigmask};

/// The signals [`defer`] holds off.
const DEFERRED: [Signal; 4] = [
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

/// How many [`Deferred`] guards are alive, in any thread.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// The signals the first [`defer`] in this process blocked that were not
/// already blocked: what a child must have unblocked to start with the mask the
/// caller gave this process. A signal the caller had blocked stays blocked.
static ADDED: OnceLock<SigSet> = OnceLock::new();

/// The calling thread's mask as it was before [`defer`], put back on drop.
#[derive(Debug)]
#[must_use = "the signals are held off only while the guard is alive"]
pub struct Deferred {
    previous: Option<SigSet>,
}

/// Hold off the terminating signals in this thread, and in every thread it
/// spawns, until the guard drops.
///
/// Never fails: a mask that cannot be set leaves the process exactly as
/// interruptible as it was, which costs a leftover file and never a run.
pub fn defer() -> Deferred {
    let mut held = SigSet::empty();
    for signal in DEFERRED {
        held.add(signal);
    }
    let mut previous = SigSet::empty();
    let previous = pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&held), Some(&mut previous))
        .ok()
        .map(|()| previous);
    if let Some(previous) = previous {
        ADDED.get_or_init(|| {
            let mut added = SigSet::empty();
            for signal in DEFERRED.into_iter().filter(|s| !previous.contains(*s)) {
                added.add(signal);
            }
            added
        });
        LIVE.fetch_add(1, Ordering::SeqCst);
    }
    Deferred { previous }
}

impl Drop for Deferred {
    fn drop(&mut self) {
        if let Some(previous) = &self.previous {
            LIVE.fetch_sub(1, Ordering::SeqCst);
            // A signal that arrived meanwhile is delivered inside this call.
            let _ = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(previous), None);
        }
    }
}

/// Have `command`'s child start without the block [`defer`] added.
///
/// A no-op unless a guard is alive somewhere in the process, so a spawn outside
/// every lookup — the run's own child, anything the daemon starts — is created
/// exactly as it was before this module existed.
pub fn release_in_child(command: &mut Command) {
    if LIVE.load(Ordering::SeqCst) == 0 {
        return;
    }
    let Some(added) = ADDED.get().copied() else {
        return;
    };
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure calls only `pthread_sigmask`, which is
    // async-signal-safe, and allocates nothing — the whole of `pre_exec`'s
    // contract. `added` is a `Copy` value moved in, so nothing is shared with
    // the parent's threads.
    unsafe {
        command.pre_exec(move || added.thread_unblock().map_err(std::io::Error::from));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked_here() -> SigSet {
        SigSet::thread_get_mask().expect("read this thread's mask")
    }

    #[test]
    fn the_guard_blocks_the_four_signals_and_restores_the_mask() {
        let before = blocked_here();
        assert!(
            !before.contains(Signal::SIGTERM),
            "the test thread already blocks SIGTERM, so this proves nothing"
        );
        {
            let _held = defer();
            let during = blocked_here();
            for signal in DEFERRED {
                assert!(during.contains(signal), "{signal:?} is not held off");
            }
            // Inherited, which is what makes it cover the concurrent lookups.
            let inherited = std::thread::spawn(blocked_here).join().expect("join");
            assert!(
                inherited.contains(Signal::SIGTERM),
                "a spawned thread is not covered"
            );
        }
        assert_eq!(
            blocked_here().contains(Signal::SIGTERM),
            before.contains(Signal::SIGTERM),
            "the mask was not restored"
        );
    }

    /// A vendor CLI spawned inside the window must still be killable, or a
    /// `Ctrl-C` would stop reaching the process the user is waiting on.
    ///
    /// Through `spawn_persistently`, the crate's one spawn site, so the test
    /// pins the wiring and not only the function.
    #[test]
    fn a_child_spawned_while_held_still_dies_of_sigterm() {
        use std::os::unix::process::ExitStatusExt;
        let _held = defer();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "kill -TERM $$; sleep 5; exit 0"]);
        let status = crate::store::exec::spawn_persistently(&mut command, None)
            .expect("spawn sh")
            .wait()
            .expect("reap sh");
        assert_eq!(
            status.signal(),
            Some(nix::libc::SIGTERM),
            "the child inherited the blocked mask: {status:?}"
        );
    }

    /// The control for the test above: without the release, the child DOES
    /// inherit the block. If this ever fails, the standard library started
    /// resetting the mask itself and `release_in_child` is redundant.
    #[test]
    fn without_the_release_a_child_inherits_the_block() {
        use std::os::unix::process::ExitStatusExt;
        let _held = defer();
        let status = Command::new("/bin/sh")
            .args(["-c", "kill -TERM $$; exit 7"])
            .status()
            .expect("spawn sh");
        assert_eq!(status.signal(), None, "{status:?}");
        assert_eq!(status.code(), Some(7), "{status:?}");
    }
}
