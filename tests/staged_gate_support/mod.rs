#![allow(dead_code)]
//! Harness for the pre-commit gate tests: tests/staged_gate.rs and
//! tests/staged_gate_cleanup.rs.
//!
//! The pre-commit gate's placement and locking, through real `git commit`s in
//! real worktrees (#137).
//!
//! # What runs, and what is a stand-in
//!
//! Real: `scripts/lib.sh`, `scripts/staged-tree.sh` and `scripts/gate_lock.py`,
//! copied out of this checkout into a throwaway repository, and the function
//! the pre-commit hook calls, `gate_staged_tree`, called the way
//! `scripts/verify.sh --staged` calls it.
//!
//! A stand-in: the throwaway repository's own `scripts/verify.sh`, which is
//! what `gate_staged_tree` runs inside the copy it made. In this repository
//! that is the whole gate and takes minutes; here it writes when it started and
//! finished and sleeps, so the tests can see which runs overlapped. The
//! stand-in is a file in the tree being gated and nothing else, so nothing here
//! is a way to make the real gate run something other than the real gate.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

pub fn scratch(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "keyless-staged-gate-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

pub fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .args(args)
        .output()
        .expect("git")
}

pub fn git_must(dir: &Path, args: &[&str]) -> String {
    let out = git(dir, args);
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Every setting a stranger's global configuration could otherwise impose on a
/// throwaway commit, plus the hooks directory, named so a global
/// `core.hooksPath` cannot point these commits at another project's hooks.
pub fn commit_args<'a>(hooks: &'a str, message: &'a str) -> Vec<&'a str> {
    vec![
        "-c",
        "user.name=gate test",
        "-c",
        "user.email=gate@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "-c",
        hooks,
        "commit",
        "-q",
        "-m",
        message,
    ]
}

/// The gated tree's `scripts/verify.sh`: one line when it starts and one when
/// it ends, both carrying a label and a time, then a sleep in between.
const STUB_VERIFY: &str = r#"#!/usr/bin/env bash
now() { python3 -I -c 'import time; print(f"{time.time():.3f}")'; }
echo "start ${GATE_TEST_LABEL:-?} $(now)" >> "$GATE_TEST_LOG"
if [ -n "${GATE_TEST_LEAK:-}" ]; then
  sleep 60 > /dev/null 2>&1 < /dev/null &
  echo $! > "$GATE_TEST_LEAK"
fi
sleep "${GATE_TEST_SLEEP:-0}"
echo "end ${GATE_TEST_LABEL:-?} $(now)" >> "$GATE_TEST_LOG"
"#;

/// What the pre-commit hook does, minus the parts of `verify.sh` that are not
/// about the copy: source the reporting, source the gate, gate the index.
const DRIVER: &str = r#"#!/usr/bin/env bash
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
source scripts/lib.sh
source scripts/staged-tree.sh || exit 1
gate_staged_tree; code=$?
[ "$GATE_FAILURES" -eq 0 ] || exit 1
exit "$code"
"#;

pub struct Repo {
    pub root: PathBuf,
    pub main: PathBuf,
    pub hooks: PathBuf,
    pub log: PathBuf,
}

impl Repo {
    /// A repository with this checkout's gate scripts, a stub `verify.sh`, and
    /// enough files that `gate_staged_tree` accepts the tree as a repository.
    pub fn new(tag: &str) -> Repo {
        let root = scratch(tag);
        let main = root.join("main");
        let hooks = root.join("hooks");
        std::fs::create_dir_all(main.join("scripts")).expect("scratch repository");
        std::fs::create_dir_all(main.join("filler")).expect("filler dir");
        std::fs::create_dir_all(&hooks).expect("hooks dir");

        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts");
        for name in ["lib.sh", "staged-tree.sh", "gate_lock.py"] {
            std::fs::copy(here.join(name), main.join("scripts").join(name))
                .unwrap_or_else(|e| panic!("copy scripts/{name}: {e}"));
        }
        std::fs::write(main.join("scripts/verify.sh"), STUB_VERIFY).expect("stub");
        for i in 0..60 {
            std::fs::write(main.join(format!("filler/{i}.txt")), format!("{i}\n")).expect("filler");
        }

        let hook = hooks.join("pre-commit");
        std::fs::write(&hook, DRIVER).expect("hook");
        chmod_x(&hook);

        git_must(&main, &["init", "-q", "-b", "trunk"]);
        git_must(&main, &["add", "-A"]);
        let none = "core.hooksPath=/dev/null/none";
        git_must(&main, &commit_args(none, "the base"));

        let log = root.join("gate.log");
        Repo {
            root,
            main,
            hooks,
            log,
        }
    }

    pub fn hooks_arg(&self) -> String {
        format!("core.hooksPath={}", self.hooks.display())
    }

    pub fn worktree(&self, name: &str) -> PathBuf {
        let path = self.root.join(name);
        git_must(
            &self.main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                name,
                path.to_str().expect("utf-8"),
            ],
        );
        path
    }

    /// Stage a change in `tree`, so the gate has a new tree to gate.
    pub fn stage(&self, tree: &Path, label: &str) {
        std::fs::write(tree.join(format!("{label}.txt")), format!("{label}\n")).expect("change");
        git_must(tree, &["add", "-A"]);
    }

    fn command(&self, program: &str, dir: &Path, label: &str, sleep: u32) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env("GATE_TEST_LOG", &self.log)
            .env("GATE_TEST_LABEL", label)
            .env("GATE_TEST_SLEEP", sleep.to_string())
            .env("GATE_LOG_DIR", self.root.join(format!("logs-{label}")))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        std::fs::create_dir_all(self.root.join(format!("logs-{label}"))).expect("log dir");
        cmd
    }

    /// `git commit` in `tree`, through the gate.
    pub fn commit(&self, tree: &Path, label: &str, sleep: u32) -> Child {
        let hooks = self.hooks_arg();
        let message = format!("gate test {label}");
        let mut cmd = self.command("git", tree, label, sleep);
        cmd.args(commit_args(&hooks, &message));
        cmd.spawn().expect("git commit")
    }

    /// The gate alone in `tree`, as `verify.sh --staged` by hand runs it.
    pub fn gate(&self, tree: &Path, label: &str, sleep: u32) -> Command {
        let mut cmd = self.command("bash", tree, label, sleep);
        cmd.arg(self.hooks.join("pre-commit"));
        cmd
    }

    /// `(start, end)` of the run labelled `label`, from the stub's log.
    pub fn span(&self, label: &str) -> (f64, f64) {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        let at = |edge: &str| -> f64 {
            log.lines()
                .find_map(|line| {
                    let mut f = line.split(' ');
                    (f.next() == Some(edge) && f.next() == Some(label))
                        .then(|| f.next().and_then(|t| t.parse().ok()))
                        .flatten()
                })
                .unwrap_or_else(|| panic!("no `{edge} {label}` in the gate log:\n{log}"))
        };
        (at("start"), at("end"))
    }

    /// Block until the stub has written `start <label>`.
    pub fn await_start(&self, label: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let want = format!("start {label} ");
        while Instant::now() < deadline {
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            if log.lines().any(|line| line.starts_with(&want)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the gate labelled {label} never started");
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn chmod_x(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).expect("stat").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).expect("chmod");
}

pub fn finish(child: Child) -> (bool, String) {
    let out = child.wait_with_output().expect("wait");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// The one-per-clone copy the old script made, as it leaves it after a run.
pub fn plant_legacy(repo: &Repo, days_idle: u32) -> PathBuf {
    let legacy = repo.main.join(".git/keyless-gate");
    std::fs::create_dir_all(legacy.join("target/debug")).expect("legacy target");
    let tree = legacy.join("tree");
    git_must(
        &repo.main,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            tree.to_str().expect("utf-8"),
            "trunk",
        ],
    );
    let head = PathBuf::from(git_must(&tree, &["rev-parse", "--absolute-git-dir"])).join("HEAD");
    if days_idle > 0 {
        age(&head, days_idle);
    }
    legacy
}

/// Set `path`'s modification time `days` into the past. Through python3, which
/// the gate needs anyway, because std cannot set a DIRECTORY's times.
pub fn age(path: &Path, days: u32) {
    let ok = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import os, sys, time; t = time.time() - int(sys.argv[2]) * 86400; \
             os.utime(sys.argv[1], (t, t))",
        ])
        .arg(path)
        .arg(days.to_string())
        .status()
        .expect("python3")
        .success();
    assert!(ok, "could not age {}", path.display());
}
