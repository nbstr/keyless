//! Where the pre-commit gate keeps its copies, and that nothing accumulates:
//! a worktree's copy goes with the worktree, and the one-per-clone copy that
//! predates them is retired once idle. The harness is in
//! tests/staged_gate_support/mod.rs.

mod staged_gate_support;

use std::path::PathBuf;
use std::process::Command;

use staged_gate_support::{Repo, age, finish, git_must, plant_legacy};

#[test]
fn removing_a_worktree_removes_its_copy() {
    let repo = Repo::new("cleanup");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let (ok, out) = finish(repo.commit(&a, "a", 0));
    assert!(ok, "the commit failed:\n{out}");

    let common = repo.main.join(".git");
    let own = PathBuf::from(git_must(&a, &["rev-parse", "--absolute-git-dir"]));
    assert!(
        own.join("keyless-staged-gate/tree").is_dir(),
        "the copy is not in the worktree's own git directory ({}), so removing \
         the worktree will not remove it",
        own.display()
    );

    git_must(
        &repo.main,
        &["worktree", "remove", "--force", a.to_str().expect("utf-8")],
    );
    git_must(&repo.main, &["worktree", "prune"]);
    let left = git_must(&repo.main, &["worktree", "list", "--porcelain"]);
    assert_eq!(
        left.lines().filter(|l| l.starts_with("worktree ")).count(),
        1,
        "a worktree registration outlived the lane it belonged to:\n{left}"
    );
    let stray = Command::new("find")
        .arg(&common)
        .args(["-name", "keyless-staged-gate"])
        .output()
        .expect("find");
    assert!(
        String::from_utf8_lossy(&stray.stdout).trim().is_empty(),
        "a gate copy outlived its worktree: {}",
        String::from_utf8_lossy(&stray.stdout)
    );
}

#[test]
fn the_legacy_copy_is_retired_only_when_idle_and_unlocked() {
    // Idle for longer than the threshold, and nobody holding it: retired.
    let repo = Repo::new("legacy-idle");
    let legacy = plant_legacy(&repo, 8);
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let out = repo.gate(&a, "a", 0).output().expect("gate");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !legacy.exists(),
        "a legacy copy idle for 8 days was not retired, so it accumulates for ever"
    );
    let list = git_must(&repo.main, &["worktree", "list", "--porcelain"]);
    assert!(
        !list.contains("keyless-gate/tree"),
        "the retired copy is still registered as a worktree:\n{list}"
    );

    // Used recently: an old-script branch is still gating there. Kept.
    let repo = Repo::new("legacy-fresh");
    let legacy = plant_legacy(&repo, 0);
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let out = repo.gate(&a, "a", 0).output().expect("gate");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        legacy.join("tree").is_dir() && legacy.join("target").is_dir(),
        "a legacy copy used today was removed under a branch still gating in it"
    );

    // Idle, and its lock is as old, but the old gate holding it is alive. Kept:
    // the holder's liveness alone has to stop this.
    let repo = Repo::new("legacy-locked");
    let legacy = plant_legacy(&repo, 8);
    std::fs::create_dir(legacy.join("lock")).expect("legacy lock");
    std::fs::write(legacy.join("lock/pid"), std::process::id().to_string()).expect("pid");
    age(&legacy.join("lock"), 8);
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let out = repo.gate(&a, "a", 0).output().expect("gate");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        legacy.join("tree").is_dir() && legacy.join("target").is_dir(),
        "a legacy copy was removed while a live old gate held its lock"
    );
}

#[test]
fn a_lock_a_killed_old_gate_left_behind_does_not_keep_the_legacy_copy_for_ever() {
    let repo = Repo::new("legacy-stale");
    let legacy = plant_legacy(&repo, 8);
    std::fs::create_dir(legacy.join("lock")).expect("legacy lock");
    // A pid that is not running: the gate itself spawned and reaped it.
    let dead = Command::new("true").spawn().expect("true");
    let dead_pid = dead.id();
    let _ = dead.wait_with_output();
    std::fs::write(legacy.join("lock/pid"), dead_pid.to_string()).expect("pid");
    age(&legacy.join("lock"), 8);
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let out = repo.gate(&a, "a", 0).output().expect("gate");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !legacy.exists(),
        "an idle legacy copy whose lock names a dead pid was kept, so one killed \
         old gate makes it permanent"
    );

    // The same dead pid, but a lock taken today: an old gate may be between
    // `mkdir` and writing its own pid. Kept.
    let repo = Repo::new("legacy-new-lock");
    let legacy = plant_legacy(&repo, 8);
    std::fs::create_dir(legacy.join("lock")).expect("legacy lock");
    std::fs::write(legacy.join("lock/pid"), dead_pid.to_string()).expect("pid");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let out = repo.gate(&a, "a", 0).output().expect("gate");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        legacy.join("tree").is_dir(),
        "a legacy copy was removed from under a lock taken today"
    );
}
