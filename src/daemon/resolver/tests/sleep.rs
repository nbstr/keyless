//! Every window is real time: a machine that slept past one wakes past it.
//!
//! The clock is driven, so "the machine slept" is a jump the test makes while
//! no awake time passes at all.

use super::*;
use crate::daemon::clock::Clock;
use crate::daemon::resolver::Source;

const FRESH: Duration = Duration::from_secs(60);
const STALE: Duration = Duration::from_secs(300);
const SILENT: Duration = Duration::from_secs(4 * 3600);

/// A resolver with all three windows open, and the seconds its clock reads.
fn sleeping(calls: &Arc<AtomicU64>, replies: Vec<Reply>) -> (Resolver, Arc<AtomicU64>) {
    let seconds = Arc::new(AtomicU64::new(1_000));
    let read = Arc::clone(&seconds);
    let resolver = Resolver::new(
        Registry::new(vec![Box::new(Scripted {
            calls: Arc::clone(calls),
            delay: Duration::ZERO,
            replies,
        })]),
        FRESH,
    )
    .with_stale_window(STALE)
    .with_silent_window(SILENT)
    .with_clock(Clock::reading(move || {
        Duration::from_secs(read.load(Ordering::SeqCst))
    }));
    (resolver, seconds)
}

fn sleep(seconds: &AtomicU64, asleep: Duration) {
    seconds.fetch_add(asleep.as_secs(), Ordering::SeqCst);
}

#[test]
fn a_value_that_slept_past_every_window_is_fetched_again() {
    let calls = Arc::new(AtomicU64::new(0));
    let (resolver, clock) = sleeping(
        &calls,
        vec![Reply::Value("decoy-before"), Reply::Value("decoy-after")],
    );
    let _ = resolver.resolve("X");
    sleep(&clock, FRESH + STALE);
    let answer = resolver.resolve("X");
    assert_eq!(answer.source, Source::Store);
    assert_eq!(value_of(&answer), "decoy-after");
}

#[test]
fn a_fresh_value_carries_the_time_the_machine_slept_as_its_age() {
    let calls = Arc::new(AtomicU64::new(0));
    let (resolver, clock) = sleeping(&calls, vec![Reply::Value("decoy")]);
    let _ = resolver.resolve("X");
    sleep(&clock, Duration::from_secs(45));
    let answer = resolver.resolve("X");
    assert_eq!(answer.source, Source::Memory);
    assert_eq!(answer.age, Some(Duration::from_secs(45)));
}

#[test]
fn a_value_that_slept_past_freshness_is_stale_and_no_longer_fresh() {
    // No refresher runs, so the refresh this queues never lands and the read
    // falls back to the value it had, marked for what it is.
    let calls = Arc::new(AtomicU64::new(0));
    let (resolver, clock) = sleeping(&calls, vec![Reply::Value("decoy")]);
    let _ = resolver.resolve("X");
    sleep(&clock, FRESH);
    let answer = resolver.resolve("X");
    assert_eq!(answer.source, Source::Stale);
    assert_eq!(answer.age, Some(FRESH));
}

#[test]
fn a_silent_store_is_covered_for_the_silent_window_of_real_time_and_no_longer() {
    let calls = Arc::new(AtomicU64::new(0));
    let (resolver, clock) = sleeping(&calls, vec![Reply::Value("decoy"), Reply::Silent]);
    let _ = resolver.resolve("X");
    sleep(&clock, SILENT - Duration::from_secs(1));
    assert_eq!(resolver.resolve("X").source, Source::Stale);
    sleep(&clock, Duration::from_secs(1));
    let answer = resolver.resolve("X");
    assert!(
        matches!(answer.outcome, Outcome::Failed { .. }),
        "a value older than the silent window was served: {:?}",
        answer.outcome
    );
}
