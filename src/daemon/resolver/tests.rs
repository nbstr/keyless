mod caching;
mod coalescing;
mod failures;
mod sleep;
mod stale;

use super::{Outcome, Resolver};
use crate::daemon::clock::Clock;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::{Registry, Store};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// How long any wait below lasts before it is called a hang. It bounds a
/// failure and nothing else: what is waited for is always an event.
const HUNG: Duration = Duration::from_secs(60);

/// A clock that moves only when a test moves it, so no window here opens or
/// closes because the machine was slow.
#[derive(Clone)]
struct Hand(Arc<Mutex<Duration>>);

impl Hand {
    fn new() -> Self {
        Hand(Arc::new(Mutex::new(Duration::from_secs(1_000))))
    }

    fn clock(&self) -> Clock {
        let reading = Arc::clone(&self.0);
        Clock::reading(move || *reading.lock().expect("not poisoned"))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().expect("not poisoned") += by;
    }
}

/// Holds a store's calls while it is shut, so "the store has not answered yet"
/// is a fact rather than a sleep that is probably long enough.
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    changed: Condvar,
}

#[derive(Default)]
struct GateState {
    shut: bool,
    held: usize,
}

impl Gate {
    fn shut(&self) {
        self.state.lock().expect("not poisoned").shut = true;
    }

    fn open(&self) {
        self.state.lock().expect("not poisoned").shut = false;
        self.changed.notify_all();
    }

    /// Called by a store: returns once the gate is open.
    fn pass(&self) {
        let mut state = self.state.lock().expect("not poisoned");
        state.held += 1;
        self.changed.notify_all();
        let (mut state, timeout) = self
            .changed
            .wait_timeout_while(state, HUNG, |state| state.shut)
            .expect("not poisoned");
        state.held -= 1;
        assert!(!timeout.timed_out(), "a gate was never opened");
    }

    /// Wait until `calls` store calls are being held.
    fn wait_until_holding(&self, calls: usize) {
        let state = self.state.lock().expect("not poisoned");
        let (_state, timeout) = self
            .changed
            .wait_timeout_while(state, HUNG, |state| state.held < calls)
            .expect("not poisoned");
        assert!(!timeout.timed_out(), "the store was never asked");
    }
}

/// Wait until `done`, for a state with nothing to be woken by.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + HUNG;
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Wait until no refresh is queued or running.
fn settled(resolver: &Resolver) {
    until("every refresh landed", || {
        let shared = resolver.lock();
        shared.inflight.is_empty() && shared.queue.is_empty()
    });
}

/// A store that counts its calls and can be held at a [`Gate`], so a race is
/// staged rather than hoped for.
struct Counting {
    calls: Arc<AtomicU64>,
    gate: Arc<Gate>,
    value: Option<&'static str>,
}

impl Store for Counting {
    fn id(&self) -> &str {
        "counting"
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.gate.pass();
        Ok(self.value.map(|v| Secret::new(v.to_owned())))
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// A second store, so ambiguity has two candidates to name.
struct Named(&'static str);

impl Store for Named {
    fn id(&self) -> &str {
        self.0
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        Ok(Some(Secret::new("decoy-two".to_owned())))
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

fn resolver(calls: &Arc<AtomicU64>, value: Option<&'static str>, ttl: Duration) -> Resolver {
    gated(calls, &Arc::default(), value, ttl)
}

fn gated(
    calls: &Arc<AtomicU64>,
    gate: &Arc<Gate>,
    value: Option<&'static str>,
    ttl: Duration,
) -> Resolver {
    Resolver::new(
        Registry::new(vec![Box::new(Counting {
            calls: Arc::clone(calls),
            gate: Arc::clone(gate),
            value,
        })]),
        ttl,
    )
}

/// What a scripted store answers on one call.
#[derive(Clone, Copy)]
enum Reply {
    Value(&'static str),
    /// The store was asked and had nothing.
    Absent,
    /// The store could not be reached — the one shape that keeps a cached
    /// value alive.
    Silent,
    /// The store answered and disowned the value.
    Verdict,
}

/// A store whose answer changes per call, so a refresh can answer
/// differently from the read that filled the cache. The last reply repeats.
struct Scripted {
    calls: Arc<AtomicU64>,
    gate: Arc<Gate>,
    replies: Vec<Reply>,
}

impl Store for Scripted {
    fn id(&self) -> &str {
        "scripted"
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) as usize;
        self.gate.pass();
        let reply = self
            .replies
            .get(call)
            .or_else(|| self.replies.last())
            .copied()
            .unwrap_or(Reply::Absent);
        match reply {
            Reply::Value(value) => Ok(Some(Secret::new(value.to_owned()))),
            Reply::Absent => Ok(None),
            Reply::Silent => Err(StoreError::Unavailable {
                store: "scripted".to_owned(),
                detail: "no answer".to_owned(),
            }),
            Reply::Verdict => Err(StoreError::Backend {
                store: "scripted".to_owned(),
                detail: "the item is in the trash".to_owned(),
            }),
        }
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// A resolver over a [`Scripted`] store, and everything a case moves by hand.
struct Rig {
    resolver: Arc<Resolver>,
    calls: Arc<AtomicU64>,
    clock: Hand,
    gate: Arc<Gate>,
}

impl Rig {
    /// `configure` sets the windows and the grace. The grace is [`HUNG`] until
    /// it does, so a refresh that can land always lands inside it.
    fn new(
        ttl: Duration,
        replies: Vec<Reply>,
        configure: impl FnOnce(Resolver) -> Resolver,
    ) -> Self {
        let (calls, clock, gate) = (Arc::default(), Hand::new(), Arc::default());
        let resolver = Resolver::new(
            Registry::new(vec![Box::new(Scripted {
                calls: Arc::clone(&calls),
                gate: Arc::clone(&gate),
                replies,
            })]),
            ttl,
        )
        .with_clock(clock.clock())
        .with_grace(HUNG);
        Rig {
            resolver: Arc::new(configure(resolver)),
            calls,
            clock,
            gate,
        }
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

fn value_of(answer: &super::Answer) -> String {
    match &answer.outcome {
        Outcome::Found(secret) => secret.expose().to_owned(),
        other => panic!("expected a value, got {other:?}"),
    }
}
