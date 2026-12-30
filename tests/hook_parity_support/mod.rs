//! The differential parity harness of ADR 0006: two hook engines on the same
//! case, in the same isolated filesystem, compared facet by facet.

#![allow(dead_code)]

pub mod compare;
pub mod corpus;
pub mod differences;
pub mod engine;
pub mod limits;
pub mod workspace;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use compare::{Mismatch, compare};
use corpus::{Case, Corpus};
use engine::{Engine, Observation, Stdout, observe};
use workspace::Workspace;

/// Counts that say a pass compared something, not nothing.
#[derive(Debug, Default, Clone)]
pub struct Exercised {
    pub cases: usize,
    pub stdout: usize,
    pub rows: usize,
    pub views: usize,
    pub per_source: BTreeMap<String, usize>,
    /// The most CPU either engine spent on one case, against the budget.
    pub heaviest_cpu: std::time::Duration,
    /// The longest either engine took on the wall, against the backstop.
    pub longest_wall: std::time::Duration,
    /// Cases the harness ended, by what ended them, either engine.
    pub ended: BTreeMap<&'static str, usize>,
}

/// The result of one pass.
pub struct Pass {
    pub mismatches: BTreeMap<String, Vec<Mismatch>>,
    pub exercised: Exercised,
    /// Both observations of every case, for the tests that read one directly.
    pub observations: BTreeMap<String, (Observation, Observation)>,
}

fn workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 12)
}

/// Run `left` and `right` on every case `keep` accepts.
pub fn pass(
    corpus: &Corpus,
    tag: &str,
    left: &Engine,
    right: &Engine,
    keep: &(dyn Fn(&Case) -> bool + Sync),
) -> Pass {
    let ws = Workspace::new(corpus, tag);
    let cases: Vec<&Case> = corpus.cases().filter(|c| keep(c)).collect();
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(cases.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers() {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(case) = cases.get(n) else { break };
                    let dirs = ws.case_dirs(n, case, corpus);
                    let l = observe(left, case, &ws, &dirs);
                    let dirs = ws.case_dirs(n, case, corpus);
                    let r = observe(right, case, &ws, &dirs);
                    results
                        .lock()
                        .expect("a worker panicked")
                        .push(((*case).clone(), l, r));
                }
            });
        }
    });
    let mut out = Pass {
        mismatches: BTreeMap::new(),
        exercised: Exercised::default(),
        observations: BTreeMap::new(),
    };
    for (case, l, r) in results.into_inner().expect("a worker panicked") {
        let e = &mut out.exercised;
        e.cases += 1;
        *e.per_source.entry(case.source.clone()).or_default() += 1;
        e.stdout += usize::from(l.stdout != Stdout::Empty);
        e.rows += usize::from(!l.rows.is_empty());
        e.views += usize::from(!l.views.is_empty());
        for o in [&l, &r] {
            e.heaviest_cpu = e.heaviest_cpu.max(o.cost.cpu);
            e.longest_wall = e.longest_wall.max(o.cost.wall);
            if let Some(reason) = o.cost.ended_by {
                *e.ended.entry(reason).or_default() += 1;
            }
        }
        let found = compare(&l, &r);
        if !found.is_empty() {
            out.mismatches.insert(case.id.clone(), found);
        }
        out.observations.insert(case.id, (l, r));
    }
    out
}
