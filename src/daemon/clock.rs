//! The clock a cached value's age is read off, which counts time asleep.
//!
//! `std::time::Instant` is `CLOCK_UPTIME_RAW` on macOS, and that clock stops
//! while the machine sleeps: a value fetched before a night's sleep would read
//! as seconds old after it. How old a value is decides whether it may still be
//! served, so its age is real time. `clock_gettime(3)` says
//! `CLOCK_MONOTONIC_RAW` "will continue to increment while the system is
//! asleep", and unlike the wall clock nobody can set it.
//!
//! The daemon runs on macOS only. Linux gives the same name to a clock that
//! stops in suspend, so a port has to pick another one here.

use std::time::Duration;

use nix::libc::CLOCK_MONOTONIC_RAW;
use nix::time::{ClockId, clock_gettime};

/// One reading. Meaningful only against another from the same [`Clock`].
///
/// `None` when the clock could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Moment(Option<Duration>);

/// Where readings come from: the system, or a test.
pub(super) struct Clock(Box<dyn Fn() -> Option<Duration> + Send + Sync>);

impl Clock {
    /// The system's clock, counting time asleep.
    pub(super) fn system() -> Self {
        Clock(Box::new(|| {
            clock_gettime(ClockId::from_raw(CLOCK_MONOTONIC_RAW))
                .ok()
                .map(Duration::from)
        }))
    }

    /// A clock that reads whatever `read` returns.
    #[cfg(test)]
    pub(super) fn reading(read: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Clock(Box::new(move || Some(read())))
    }

    pub(super) fn now(&self) -> Moment {
        Moment((self.0)())
    }

    /// How long ago `moment` was. A clock that could not be read makes it
    /// longer ago than any window, so nothing is served on an unknown age.
    pub(super) fn since(&self, moment: Moment) -> Duration {
        match (self.now().0, moment.0) {
            (Some(now), Some(then)) => now.saturating_sub(then),
            _ => Duration::MAX,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Clock, Moment};
    use nix::libc::CLOCK_MONOTONIC_RAW;
    use nix::time::{ClockId, clock_gettime};
    use std::time::Duration;

    #[test]
    fn the_system_clock_is_the_one_that_counts_sleep() {
        // Bracketed, so on a machine that has slept since it booted a clock
        // that stops asleep falls below the first reading.
        let raw = || {
            Duration::from(
                clock_gettime(ClockId::from_raw(CLOCK_MONOTONIC_RAW)).expect("a readable clock"),
            )
        };
        let before = raw();
        let Moment(read) = Clock::system().now();
        let after = raw();
        let read = read.expect("a readable clock");
        assert!(
            before <= read && read <= after,
            "{before:?} {read:?} {after:?}"
        );
    }

    #[test]
    fn a_reading_that_failed_is_older_than_any_window() {
        assert_eq!(Clock::system().since(Moment(None)), Duration::MAX);
    }
}
