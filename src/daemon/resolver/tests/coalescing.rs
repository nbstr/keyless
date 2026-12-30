use super::*;

#[test]
fn twenty_concurrent_requests_make_one_upstream_call() {
    // The store is held until the other nineteen are waiting on its one call,
    // so all twenty overlap however slowly the machine starts their threads.
    let calls = Arc::new(AtomicU64::new(0));
    let gate = Arc::new(Gate::default());
    gate.shut();
    let resolver = gated(&calls, &gate, Some("decoy-single-flight"), Duration::ZERO);
    std::thread::scope(|scope| {
        for _ in 0..20 {
            scope.spawn(|| match resolver.resolve("SHARED").outcome {
                Outcome::Found(secret) => {
                    assert_eq!(secret.expose(), "decoy-single-flight");
                }
                other => panic!("expected a value, got {other:?}"),
            });
        }
        // Everybody holding the flight: the map, and each of the twenty.
        until("twenty callers share one flight", || {
            resolver
                .lock()
                .inflight
                .get("SHARED")
                .is_some_and(|flight| Arc::strong_count(flight) == 21)
        });
        gate.open();
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "twenty simultaneous requests for one name must reach the store once"
    );
    assert_eq!(resolver.upstream_calls(), 1);
}

#[test]
fn different_names_are_not_coalesced_with_each_other() {
    // The negative control for the test above: if `resolve` coalesced
    // everything rather than per name, the store would never hold six calls at
    // once, and this would end as a hang.
    let calls = Arc::new(AtomicU64::new(0));
    let gate = Arc::new(Gate::default());
    gate.shut();
    let resolver = gated(&calls, &gate, Some("decoy"), Duration::ZERO);
    std::thread::scope(|scope| {
        for i in 0..6 {
            let resolver = &resolver;
            scope.spawn(move || {
                let _ = resolver.resolve(&format!("NAME_{i}"));
            });
        }
        gate.wait_until_holding(6);
        gate.open();
    });
    assert_eq!(calls.load(Ordering::SeqCst), 6);
}
