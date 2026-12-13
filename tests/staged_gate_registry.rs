//! The worktree registry every copy is registered in, and which every
//! worktree of one clone shares (#152).
//!
//! Each gate's copy is a linked worktree, so it is an entry in the clone's one
//! `.git/worktrees/`. `git worktree add` reads EVERY entry there before adding
//! its own, and git writes an entry's files non-atomically: there is a moment
//! when another entry's `commondir` exists and is empty, and an add that reads
//! it then dies with `failed to read …/commondir`. These tests force that
//! moment rather than wait for a loaded machine to hit it. The harness is in
//! tests/staged_gate_support/mod.rs.

mod staged_gate_support;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use staged_gate_support::{Repo, chmod_x, finish};

/// Plant the state `git worktree add` leaves an entry in between creating its
/// `commondir` and writing it: every file present, `commondir` empty.
fn plant_half_registered(repo: &Repo, name: &str) -> PathBuf {
    let entry = repo.main.join(".git/worktrees").join(name);
    std::fs::create_dir_all(&entry).expect("entry");
    std::fs::write(entry.join("locked"), "initializing").expect("locked");
    let path = repo.root.join("elsewhere").join(name).join(".git");
    std::fs::write(entry.join("gitdir"), format!("{}\n", path.display())).expect("gitdir");
    std::fs::write(entry.join("HEAD"), format!("{}\n", "0".repeat(40))).expect("HEAD");
    std::fs::write(entry.join("commondir"), "").expect("commondir");
    entry
}

/// Collect a child's stdout as it arrives, so a test can see a line before the
/// child exits.
fn tee_stdout(child: &mut Child) -> Arc<Mutex<String>> {
    let seen = Arc::new(Mutex::new(String::new()));
    let mut out = child.stdout.take().expect("piped stdout");
    let sink = Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock()
                .expect("stdout buffer")
                .push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    seen
}

#[test]
fn a_gate_waits_while_another_gate_is_registering_its_copy() {
    let repo = Repo::new("registry-wait");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");

    // Another worktree's gate, in the middle of `git worktree add`: it holds
    // the registry lock, and its entry is half-written.
    let lock = File::create(repo.main.join(".git/keyless-staged-gate.lock")).expect("lock file");
    lock.lock().expect("take the registry lock");
    let entry = plant_half_registered(&repo, "tree");

    let mut gate = repo.gate(&a, "a", 0).spawn().expect("gate");
    let seen = tee_stdout(&mut gate);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if seen
            .lock()
            .expect("buffer")
            .contains("waiting for the worktree registry")
        {
            break;
        }
        if let Some(status) = gate.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut e) = gate.stderr.take() {
                let _ = e.read_to_string(&mut err);
            }
            std::thread::sleep(Duration::from_millis(200));
            panic!(
                "the gate went ahead while another gate held the registry, and \
                 ended {status}:\n{}{err}",
                seen.lock().expect("buffer")
            );
        }
        assert!(
            Instant::now() < deadline,
            "the gate neither waited nor ended:\n{}",
            seen.lock().expect("buffer")
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // The other gate's add completes, and it lets go.
    std::fs::write(entry.join("commondir"), "../..\n").expect("commondir");
    std::fs::remove_file(entry.join("locked")).expect("unlock entry");
    drop(lock);

    let (ok, rest) = finish(gate);
    std::thread::sleep(Duration::from_millis(200));
    let out = format!("{}{rest}", seen.lock().expect("buffer"));
    assert!(ok, "the gate failed after the registry was free:\n{out}");
    assert!(
        out.contains("the subject is the index"),
        "the gate passed without materialising its copy:\n{out}"
    );
}

/// A `git` that fails its first `worktree add` the way a concurrent add from
/// outside any gate makes it fail, then is the real git.
fn shim_git(dir: &Path, marker: &Path) -> PathBuf {
    let real = String::from_utf8(
        std::process::Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .expect("command -v git")
            .stdout,
    )
    .expect("utf-8");
    let bin = dir.join("shim-bin");
    std::fs::create_dir_all(&bin).expect("shim dir");
    let script = format!(
        "#!/usr/bin/env bash\n\
         case \" $* \" in\n\
           *' worktree add '*)\n\
             if [ ! -e '{marker}' ]; then\n\
               : > '{marker}'\n\
               echo 'fatal: failed to read /x/.git/worktrees/tree/commondir: Undefined error: 0' >&2\n\
               exit 128\n\
             fi ;;\n\
         esac\n\
         exec '{real}' \"$@\"\n",
        marker = marker.display(),
        real = real.trim(),
    );
    let git = bin.join("git");
    std::fs::write(&git, script).expect("shim");
    chmod_x(&git);
    bin
}

#[test]
fn a_registry_race_from_outside_the_gates_is_retried() {
    let repo = Repo::new("registry-retry");
    let a = repo.worktree("lane-a");
    repo.stage(&a, "a");
    let marker = repo.root.join("shim-fired");
    let bin = shim_git(&repo.root, &marker);
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let out = repo
        .gate(&a, "a", 0)
        .env("PATH", path)
        .output()
        .expect("gate");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        marker.exists(),
        "the shim never failed an add, so this test proved nothing:\n{text}"
    );
    assert!(
        out.status.success(),
        "one transient registry failure failed the gate:\n{text}"
    );
}
