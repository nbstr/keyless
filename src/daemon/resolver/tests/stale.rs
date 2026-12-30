use super::*;
use crate::daemon::resolver::refresh::REFRESH_RETRY_FLOOR;
use crate::daemon::resolver::{FailureKind, Source};

const FRESH: Duration = Duration::from_secs(60);
const STALE: Duration = Duration::from_secs(600);

/// A stale window, and a refresh that lands inside the grace whenever its store
/// answers at all.
fn stale(replies: Vec<Reply>) -> Rig {
    Rig::new(FRESH, replies, |r| r.with_stale_window(STALE))
}

/// The same, with no grace: every read past freshness is one the refresh was
/// too slow for.
fn impatient(replies: Vec<Reply>) -> Rig {
    Rig::new(FRESH, replies, |r| {
        r.with_stale_window(STALE).with_grace(Duration::ZERO)
    })
}

#[test]
fn a_fresh_value_is_served_from_memory_and_says_where_it_came_from() {
    let rig = stale(vec![Reply::Value("decoy-warm")]);
    assert_eq!(rig.resolver.resolve("X").source, Source::Store);
    let second = rig.resolver.resolve("X");
    assert_eq!(second.source, Source::Memory);
    assert_eq!(value_of(&second), "decoy-warm");
    assert_eq!(rig.calls(), 1);
}

#[test]
fn a_store_slower_than_the_grace_is_answered_from_memory_meanwhile() {
    // The property the whole mechanism exists for: past freshness, with a
    // store that takes longer than a caller should wait, the caller gets
    // the value it had rather than the vendor's latency.
    let rig = impatient(vec![
        Reply::Value("decoy-first"),
        Reply::Value("decoy-second"),
    ]);
    let refresher = Resolver::start(&rig.resolver);
    let cold = rig.resolver.resolve("X");
    assert_eq!(cold.source, Source::Store);
    assert_eq!(value_of(&cold), "decoy-first");

    rig.gate.shut();
    rig.clock.advance(FRESH);
    let stale = rig.resolver.resolve("X");
    assert_eq!(stale.source, Source::Stale, "{:?}", stale.outcome);
    assert_eq!(value_of(&stale), "decoy-first");

    // The refresh lands on its own, off this caller's request, and what it
    // fetched is what the next reader gets.
    rig.gate.wait_until_holding(1);
    rig.gate.open();
    settled(&rig.resolver);
    let refreshed = rig.resolver.resolve("X");
    assert_eq!(refreshed.source, Source::Memory);
    assert_eq!(value_of(&refreshed), "decoy-second");
    assert_eq!(
        rig.calls(),
        2,
        "the store was asked more than once for the one refresh"
    );
    drop(refresher);
}

#[test]
fn a_stale_read_starts_one_refresh_however_many_readers() {
    let rig = impatient(vec![Reply::Value("decoy")]);
    let refresher = Resolver::start(&rig.resolver);
    let _ = rig.resolver.resolve("X");
    rig.gate.shut();
    rig.clock.advance(FRESH);

    // The store holds the first refresh for as long as readers keep arriving.
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| assert_eq!(rig.resolver.resolve("X").source, Source::Stale));
        }
    });
    rig.gate.wait_until_holding(1);
    rig.gate.open();
    settled(&rig.resolver);
    assert_eq!(
        rig.calls(),
        2,
        "ten readers past freshness must start one refresh between them"
    );
    drop(refresher);
}

#[test]
fn a_store_that_could_not_answer_keeps_the_value_and_is_not_asked_again_at_once() {
    let rig = stale(vec![Reply::Value("decoy-held"), Reply::Silent]);
    let refresher = Resolver::start(&rig.resolver);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH);

    let served = rig.resolver.resolve("X");
    assert_eq!(served.source, Source::Stale);
    assert_eq!(value_of(&served), "decoy-held");

    // The floor holds the next reads off the store while the value is
    // being served from memory anyway.
    for _ in 0..5 {
        assert_eq!(value_of(&rig.resolver.resolve("X")), "decoy-held");
    }
    assert_eq!(rig.calls(), 2);

    // And it is a floor, not a stop.
    rig.clock.advance(REFRESH_RETRY_FLOOR);
    assert_eq!(value_of(&rig.resolver.resolve("X")), "decoy-held");
    assert_eq!(rig.calls(), 3);
    drop(refresher);
}

#[test]
fn a_store_that_disowns_the_value_evicts_it_rather_than_serving_it_stale() {
    let rig = stale(vec![Reply::Value("decoy-gone"), Reply::Verdict]);
    let refresher = Resolver::start(&rig.resolver);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH);

    let answered = rig.resolver.resolve("X");
    assert_eq!(answered.source, Source::Store);
    assert!(
        matches!(
            &answered.outcome,
            Outcome::Failed { reason, kind: FailureKind::Verdict } if reason.contains("trash")
        ),
        "{:?}",
        answered.outcome
    );
    assert_eq!(
        rig.resolver.cached_len(),
        0,
        "a disowned value stayed cached"
    );
    drop(refresher);
}

#[test]
fn an_absence_from_a_refresh_evicts_the_value_too() {
    let rig = stale(vec![Reply::Value("decoy-removed"), Reply::Absent]);
    let refresher = Resolver::start(&rig.resolver);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH);

    let answered = rig.resolver.resolve("X");
    assert!(
        matches!(answered.outcome, Outcome::Absent),
        "expected the store's own absence, got {:?} from {:?}",
        answered.outcome,
        answered.source
    );
    assert_eq!(rig.resolver.cached_len(), 0);
    drop(refresher);
}

#[test]
fn a_zero_ttl_disables_stale_serving_too() {
    // One key turns the whole mechanism off. A daemon told to cache
    // nothing must not acquire a five-minute window through a second key.
    let rig = Rig::new(Duration::ZERO, vec![Reply::Value("decoy")], |r| {
        r.with_stale_window(STALE)
    });
    for _ in 0..3 {
        assert_eq!(rig.resolver.resolve("X").source, Source::Store);
    }
    assert_eq!(rig.calls(), 3);
    assert_eq!(rig.resolver.cached_len(), 0);
}

#[test]
fn a_value_past_both_windows_is_fetched_on_the_request_itself() {
    let rig = stale(vec![Reply::Value("decoy-old"), Reply::Value("decoy-new")]);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH + STALE);
    let answered = rig.resolver.resolve("X");
    assert_eq!(answered.source, Source::Store);
    assert_eq!(value_of(&answered), "decoy-new");
    assert_eq!(rig.calls(), 2);
}

#[test]
fn stale_serving_asks_no_more_often_than_expiry_alone_did() {
    // The volume claim, measured rather than argued: the same read
    // schedule against a resolver with a stale window and one without.
    fn calls_under(stale: Duration) -> u64 {
        let rig = Rig::new(FRESH, vec![Reply::Value("decoy")], |r| {
            r.with_stale_window(stale)
        });
        let refresher = Resolver::start(&rig.resolver);
        for _ in 0..4 {
            let _ = rig.resolver.resolve("X");
            let _ = rig.resolver.resolve("X");
            rig.clock.advance(FRESH + FRESH / 2);
        }
        settled(&rig.resolver);
        drop(refresher);
        rig.calls()
    }
    // One per time the value ran out, and the same either way.
    assert_eq!(calls_under(Duration::ZERO), 4);
    assert_eq!(calls_under(STALE), 4);
}

#[test]
fn clearing_the_cache_during_a_refresh_leaves_it_empty() {
    let rig = impatient(vec![Reply::Value("decoy-one"), Reply::Value("decoy-two")]);
    let refresher = Resolver::start(&rig.resolver);
    let _ = rig.resolver.resolve("X");
    rig.gate.shut();
    rig.clock.advance(FRESH);
    let _ = rig.resolver.resolve("X"); // starts a refresh, serves the old value
    rig.gate.wait_until_holding(1);
    rig.resolver.clear_cache();
    rig.gate.open();
    settled(&rig.resolver);
    assert_eq!(
        rig.resolver.cached_len(),
        0,
        "a refresh in flight refilled a cache that had been cleared"
    );
    drop(refresher);
}

#[test]
fn clearing_the_cache_strands_nobody_on_a_refresh_still_queued() {
    // No worker has taken the refresh when the cache is cleared, and the next
    // reader joins its flight. Something has to land it.
    let rig = impatient(vec![Reply::Value("decoy-one"), Reply::Value("decoy-two")]);
    let _ = rig.resolver.resolve("X");
    rig.clock.advance(FRESH);
    let _ = rig.resolver.resolve("X");
    rig.resolver.clear_cache();

    let refresher = Resolver::start(&rig.resolver);
    let (answered, answer) = std::sync::mpsc::channel();
    let resolver = Arc::clone(&rig.resolver);
    std::thread::spawn(move || {
        let _ = answered.send(value_of(&resolver.resolve("X")));
    });
    let value = answer
        .recv_timeout(HUNG)
        .expect("a reader waited on a refresh nobody was going to run");
    assert_eq!(value, "decoy-two");
    drop(refresher);
}
