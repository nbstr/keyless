//! The pre-commit gate's locking: worktrees gate in parallel, one worktree
//! gating twice waits its turn (#137). The harness, and what in it is real and
//! what is a stand-in, is in tests/staged_gate_support/mod.rs.

mod staged_gate_support;

use std::process::Command;
use std::time::{Duration, Instant};

use staged_gate_support::{Repo, finish, git_must};

#[test]
fn two_worktrees_gate_in_parallel_and_both_commit() {
    let repo = Repo::new("parallel");
    let a = repo.worktree("lane-a");
    let b = repo.worktree("lane-b");
    repo.stage(&a, "a");
    repo.stage(&b, "b");
    let base = git_must(&repo.main, &["rev-parse", "trunk"]);

    let first = repo.commit(&a, "a", 3);
    let second = repo.commit(&b, "b", 3);
    let (a_ok, a_out) = finish(first);
    let (b_ok, b_out) = finish(second);
    assert!(a_ok, "lane a's commit failed:\n{a_out}");
    assert!(b_ok, "lane b's commit failed:\n{b_out}");

    for (lane, label) in [("lane-a", "a"), ("lane-b", "b")] {
        let tip = git_must(&repo.main, &["rev-parse", lane]);
        assert_ne!(tip, base, "{lane} did not move, so nothing was committed");
        let files = git_must(&repo.main, &["ls-tree", "--name-only", lane]);
        assert!(
            files.lines().any(|f| f == format!("{label}.txt")),
            "{lane}'s commit does not carry what was staged: {files}"
        );
    }

    let (a_start, a_end) = repo.span("a");
    let (b_start, b_end) = repo.span("b");
    assert!(
        a_start < b_end && b_start < a_end,
        "the two worktrees' gates did not overlap — a [{a_start}, {a_end}], \
         b [{b_start}, {b_end}] — so they still share one lock"
    );
    assert!(
        !a_out.contains("waiting for gate") && !b_out.contains("waiting for gate"),
        "a gate in one worktree waited on another worktree's:\n{a_out}\n{b_out}"
    );
}

#[test]
fn the_same_worktree_twice_waits_then_gates() {
    let repo = Repo::new("same-tree");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");

    let first = repo.gate(&a, "first", 3).spawn().expect("first gate");
    let holder = first.id();
    repo.await_start("first");
    let second = repo.gate(&a, "second", 0).spawn().expect("second gate");

    let (first_ok, first_out) = finish(first);
    let (second_ok, second_out) = finish(second);
    assert!(first_ok, "the first gate failed:\n{first_out}");
    assert!(
        second_ok,
        "the second gate in the same worktree did not wait and then pass:\n{second_out}"
    );
    assert!(
        second_out.contains(&format!("waiting for gate held by pid {holder}")),
        "the second gate did not say whose turn it was waiting for (pid {holder}):\n{second_out}"
    );
    let (_, first_end) = repo.span("first");
    let (second_start, _) = repo.span("second");
    assert!(
        second_start >= first_end,
        "the second gate ran at {second_start}, before the first finished at {first_end}, \
         so both checked out over one copy at once"
    );
}

#[test]
fn a_wait_is_bounded_and_names_the_holder() {
    let repo = Repo::new("bounded");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");

    let first = repo.gate(&a, "holder", 8).spawn().expect("holder gate");
    let holder = first.id();
    repo.await_start("holder");
    let began = Instant::now();
    let second = repo
        .gate(&a, "waiter", 0)
        .env("KEYLESS_GATE_WAIT_SECS", "1")
        .spawn()
        .expect("waiting gate");
    let (second_ok, second_out) = finish(second);
    let waited = began.elapsed();
    let (first_ok, first_out) = finish(first);

    assert!(first_ok, "the holding gate failed:\n{first_out}");
    assert!(
        !second_ok,
        "a gate that could not get the lock within its bound passed:\n{second_out}"
    );
    assert!(
        second_out.contains(&format!("still held by pid {holder} after 1s")),
        "the give-up did not name the holder and the bound:\n{second_out}"
    );
    assert!(
        waited < Duration::from_secs(6),
        "the waiter gave up after {waited:?}, not near its 1 s bound"
    );
}

#[test]
fn a_process_the_gated_run_leaves_behind_does_not_hold_the_lock() {
    let repo = Repo::new("leak");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let leaked = repo.root.join("leaked.pid");

    let first = repo
        .gate(&a, "leaker", 0)
        .env("GATE_TEST_LEAK", &leaked)
        .output()
        .expect("leaking gate");
    let leaked_pid = std::fs::read_to_string(&leaked)
        .expect("the stub recorded the process it left running")
        .trim()
        .to_owned();

    let second = repo
        .gate(&a, "after", 0)
        .env("KEYLESS_GATE_WAIT_SECS", "2")
        .output()
        .expect("second gate");
    // Exact pid: the one process this test started and left running.
    let _ = Command::new("kill").arg(&leaked_pid).status();

    assert!(
        first.status.success(),
        "the leaking gate failed:\n{}",
        String::from_utf8_lossy(&first.stdout)
    );
    let text = String::from_utf8_lossy(&second.stdout).into_owned();
    assert!(
        second.status.success() && !text.contains("waiting for gate"),
        "a process left running by the gated run (pid {leaked_pid}) held the \
         worktree's lock after its gate ended:\n{text}"
    );
}
