//! The probe env file: its name cannot collide, and a killed process's file
//! does not outlive the process by more than one later lookup.

use crate::store::proton::probe_file::{TempEnvFile, sweep_orphans};

/// A fresh, empty directory standing in for `TMPDIR`.
///
/// Its own directory rather than the real temp dir, so the leftovers a test
/// plants are seen by that test alone and a sweep can never touch a probe file
/// some other test, or some other `keyless`, is using right now.
fn temp_dir_for(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "keyless-probe-file-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// The incident, reproduced: a file already sits at every name a probe in this
/// process could have been given by `<pid>-<sequence>` naming.
///
/// A caller that kills `keyless` on a timeout skips the cleanup, so the file
/// stays. A later `keyless` that the OS happens to give the same pid then
/// counts its sequence from 0 again and meets that file under `O_EXCL`:
/// measured, `cannot write a probe env file: File exists (os error 17)` and the
/// name degrades. Planting the leftovers at THIS process's pid is exactly the
/// pid-reuse case, without having to win a race for a pid.
///
/// 4096 covers every sequence number the lib suite reaches by a wide margin;
/// the old code fails on the first probe it makes after the plant whatever the
/// sequence happens to stand at.
#[test]
fn a_leftover_at_a_reused_pid_does_not_fail_the_next_probe() {
    let dir = temp_dir_for("reused-pid");
    let pid = std::process::id();
    for sequence in 0..4096u32 {
        std::fs::write(
            dir.join(format!("keyless-probe-{pid}-{sequence}.env")),
            "LEFTOVER\n",
        )
        .expect("plant a leftover");
    }

    let path = {
        let file = TempEnvFile::create(&dir, "pass://Personal/Router/password")
            .expect("a leftover from a killed process must not fail the lookup");
        let body = std::fs::read_to_string(&file.path).expect("readable");
        assert_eq!(body, "KEYLESS_PROBE=pass://Personal/Router/password\n");
        file.path.clone()
    };
    assert!(!path.exists(), "the probe file outlived its lookup");

    // Nothing planted was overwritten or removed: a live process's file is
    // still `<pid>-<n>.env` for a `keyless` built before this fix.
    for sequence in 0..4096u32 {
        let planted = dir.join(format!("keyless-probe-{pid}-{sequence}.env"));
        assert_eq!(
            std::fs::read_to_string(&planted).ok().as_deref(),
            Some("LEFTOVER\n"),
            "{} was touched",
            planted.display()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pid that existed a moment ago and does not now: a child, spawned and
/// reaped. The OS could hand it out again before the sweep runs, which would
/// make a "removed" assertion fail rather than pass — a false red, never a
/// false green.
fn a_dead_pid() -> u32 {
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    child.wait().expect("reap true");
    pid
}

fn plant(dir: &std::path::Path, name: &str, age: std::time::Duration) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, "LEFTOVER\n").expect("plant");
    let times = std::fs::FileTimes::new().set_modified(std::time::SystemTime::now() - age);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .expect("reopen to backdate")
        .set_times(times)
        .expect("backdate");
    path
}

/// `SIGKILL` cannot be caught, so a killed process's file is removed by the
/// next process that probes — and only a file that is provably nobody's.
#[test]
fn the_sweep_removes_only_old_files_of_dead_processes() {
    let dir = temp_dir_for("sweep");
    let dead = a_dead_pid();
    let own = std::process::id();
    let hour = std::time::Duration::from_secs(3600);
    let fresh = std::time::Duration::ZERO;

    // Removed: both name forms, from a dead pid, older than any probe lives.
    let old_form = plant(&dir, &format!("keyless-probe-{dead}-7.env"), hour);
    let new_form = plant(
        &dir,
        &format!("keyless-probe-{dead}-00ff00ff00ff00ff.env"),
        hour,
    );

    // Kept: every condition the sweep requires, broken one at a time.
    let young = plant(&dir, &format!("keyless-probe-{dead}-young.env"), fresh);
    let alive = plant(&dir, &format!("keyless-probe-{own}-1.env"), hour);
    let init = plant(&dir, "keyless-probe-1-1.env", hour);
    let not_ours = plant(&dir, &format!("other-probe-{dead}-1.env"), hour);
    let wrong_suffix = plant(&dir, &format!("keyless-probe-{dead}-1.txt"), hour);
    let no_tail = plant(&dir, &format!("keyless-probe-{dead}-.env"), hour);
    let directory = dir.join(format!("keyless-probe-{dead}-dir.env"));
    std::fs::create_dir(&directory).expect("plant a directory");

    sweep_orphans(&dir, std::time::SystemTime::now());

    assert!(!old_form.exists(), "the old-form orphan survived");
    assert!(!new_form.exists(), "the new-form orphan survived");
    for kept in [
        &young,
        &alive,
        &init,
        &not_ours,
        &wrong_suffix,
        &no_tail,
        &directory,
    ] {
        assert!(kept.exists(), "{} was removed", kept.display());
    }
    let _ = std::fs::remove_dir_all(&dir);
}
