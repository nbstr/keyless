//! Every window is real time: a machine that slept past one wakes past it.
//!
//! The clock is driven, so "the machine slept" is a jump the test makes while
//! no awake time passes at all.

use super::*;
use crate::daemon::resolver::Source;

const FRESH: Duration = Duration::from_secs(60);
const STALE: Duration = Duration::from_secs(300);
const SILENT: Duration = Duration::from_secs(4 * 3600);

/// All three windows open, and no refresher running, so a refresh one of these
/// reads queues never lands and is not waited for.
fn sleeping(replies: Vec<Reply>) -> Rig {
    Rig::new(FRESH, replies, |resolver| {
        resolver
            .with_stale_window(STALE)
            .with_silent_window(SILENT)
            .with_grace(Duration::ZERO)
    })
}

#[test]
fn a_value_that_slept_past_every_window_is_fetched_again() {
    let rig = sleeping(vec![
        Reply::Value("decoy-before"),
        Reply::Value("decoy-after"),
    ]);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH + STALE);
    let answer = rig.resolver.resolve("X");
    assert_eq!(answer.source, Source::Store);
    assert_eq!(value_of(&answer), "decoy-after");
}

#[test]
fn a_fresh_value_carries_the_time_the_machine_slept_as_its_age() {
    let rig = sleeping(vec![Reply::Value("decoy")]);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(Duration::from_secs(45));
    let answer = rig.resolver.resolve("X");
    assert_eq!(answer.source, Source::Memory);
    assert_eq!(answer.age, Some(Duration::from_secs(45)));
}

#[test]
fn a_value_that_slept_past_freshness_is_stale_and_no_longer_fresh() {
    let rig = sleeping(vec![Reply::Value("decoy")]);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH);
    let answer = rig.resolver.resolve("X");
    assert_eq!(answer.source, Source::Stale);
    assert_eq!(answer.age, Some(FRESH));
}

#[test]
fn a_silent_store_is_covered_for_the_silent_window_of_real_time_and_no_longer() {
    let rig = sleeping(vec![Reply::Value("decoy"), Reply::Silent]);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(SILENT - Duration::from_secs(1));
    assert_eq!(rig.resolver.resolve("X").source, Source::Stale);
    rig.clock.advance(Duration::from_secs(1));
    let answer = rig.resolver.resolve("X");
    assert!(
        matches!(answer.outcome, Outcome::Failed { .. }),
        "a value older than the silent window was served: {:?}",
        answer.outcome
    );
}
