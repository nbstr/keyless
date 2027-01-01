//! What a panic does in this crate's binaries: it aborts, except inside a check
//! the hook engine is isolating.
//!
//! The release profile unwinds, because the hook engine needs a panicking check
//! to cost that check alone (`docs/adr/0006-the-binary-is-the-only-artifact.md`).
//! Everything else in the crate was written against a panic that ends the
//! process before a single frame unwinds: `crate::secret` documents the
//! scrub's limit on the panic path against it, and a `keylessd` thread that
//! unwound would die alone and leave the daemon serving without it. So the first
//! statement of `keyless`'s and `keylessd`'s `main` is [`install`], and from
//! then on a panic anywhere but inside [`isolate`] prints the default report and
//! calls [`std::process::abort`] from the hook, before any frame unwinds or any
//! destructor runs. A panic a debug build drives on purpose ([`test_panic_at`])
//! ends by SIGKILL instead, for the reason [`DRIVEN`] gives.
//!
//! Inside [`isolate`] the hook writes nothing at all, because the panic message
//! of a check may carry what the check was reading, and the caller records the
//! check's id instead. The flag is per thread: a thread a check spawns is not
//! isolated, and a panic there aborts.

use std::cell::Cell;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

thread_local! {
    static ISOLATING: Cell<bool> = const { Cell::new(false) };
}

/// Set by [`test_panic_at`] just before the panic it drives, in a debug build.
/// Such a panic ends the process by SIGKILL instead of an abort: macOS files a
/// crash report, and puts up a dialog, for every SIGABRT, and the suites drive
/// thousands of these. Either signal ends the process before a frame unwinds,
/// with no exit status and nothing more written, which is the property the
/// tests hold. A release build never sets it, so a real panic still aborts.
static DRIVEN: AtomicBool = AtomicBool::new(false);

/// Install the abort-unless-isolating panic hook. Idempotent.
///
/// The default report is kept and printed first, so an abort still says where
/// it happened.
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let report = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if ISOLATING.with(Cell::get) {
                return;
            }
            report(info);
            if DRIVEN.load(Ordering::SeqCst) {
                let _ = nix::sys::signal::raise(nix::sys::signal::Signal::SIGKILL);
            }
            std::process::abort();
        }));
    });
}

/// A closure run by [`isolate`] panicked. Carries nothing from the panic: its
/// message is dropped unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Panicked;

/// Run `f`, turning a panic inside it into [`Panicked`].
///
/// With [`install`]ed, the panic writes nothing to stderr. The previous flag is
/// restored on the way out, so an isolate inside an isolate leaves the outer
/// one isolating.
///
/// # Errors
///
/// [`Panicked`] when `f` panicked.
pub fn isolate<T>(f: impl FnOnce() -> T) -> Result<T, Panicked> {
    let was = ISOLATING.with(|flag| flag.replace(true));
    let outcome = panic::catch_unwind(AssertUnwindSafe(f));
    ISOLATING.with(|flag| flag.set(was));
    outcome.map_err(|payload| {
        drop(payload);
        Panicked
    })
}

/// The variable that drives a panic through an entry point, in a debug build.
pub const TEST_PANIC: &str = "KEYLESS_TEST_PANIC";

/// Whether this debug build was asked to panic at `site`: `KEYLESS_TEST_PANIC`
/// is exactly `site`. Always `false` in a release build, which reads no such
/// variable, so no environment can crash a shipped binary on purpose.
///
/// The sites are `keyless` and `keylessd` (the first statement after
/// [`install`] in each `main`) and `hook-engine` (inside the hook engine,
/// outside any check). The tests that drive them are what prove the hook is
/// installed first and aborts.
#[must_use]
pub fn test_trigger(site: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var_os(TEST_PANIC).is_some_and(|value| value == site)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = site;
        false
    }
}

/// The variable that registers the hook engine's always-panicking check,
/// `KL-TEST-PANIC`, ahead of every other, in a debug build. The parity harness
/// sets it for its isolation pass.
pub const PANICKING_CHECK: &str = "KEYLESS_HOOK_TEST_PANICKING_CHECK";

/// Whether this debug build was asked to register the panicking check:
/// `KEYLESS_HOOK_TEST_PANICKING_CHECK` is exactly `1`. Always `false` in a
/// release build, which reads no such variable.
#[must_use]
pub fn panicking_check_requested() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var_os(PANICKING_CHECK).is_some_and(|value| value == "1")
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// Panic here when [`test_trigger`] says so.
#[allow(clippy::panic)]
pub fn test_panic_at(site: &str) {
    if test_trigger(site) {
        DRIVEN.store(true, Ordering::SeqCst);
        panic!("{TEST_PANIC}={site}");
    }
}

#[cfg(test)]
mod tests {
    use super::{Panicked, isolate};

    #[test]
    fn a_panic_inside_isolate_is_an_error_and_the_flag_is_restored() {
        let outcome: Result<(), Panicked> = isolate(|| panic!("decoy"));
        assert_eq!(outcome, Err(Panicked));
        assert!(!super::ISOLATING.with(std::cell::Cell::get));
        assert_eq!(isolate(|| 7), Ok(7));
    }

    #[test]
    fn a_nested_isolate_leaves_the_outer_one_isolating() {
        let outer = isolate(|| {
            let inner: Result<(), Panicked> = isolate(|| panic!("inner"));
            assert_eq!(inner, Err(Panicked));
            super::ISOLATING.with(std::cell::Cell::get)
        });
        assert_eq!(outer, Ok(true));
    }
}
