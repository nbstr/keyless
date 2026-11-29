//! A `SIGTERM` that lands while a Proton probe is in flight still kills the run
//! — and no longer leaves the probe's env file behind.
//!
//! Against the real binary, because the property is about a process dying:
//! a library call cannot be sent a signal without taking the test harness with
//! it.

mod stores_support;
mod support;

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use support::backend::Backend;
use support::proton::stub_pass_cli;
use support::{SCOPED_SESSION_DIR, scratch};

use stores_support::PROTON_REFERENCE;

const BIN: &str = env!("CARGO_BIN_EXE_keyless");

/// Every probe env file in `dir`, by name.
fn probe_files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("list the temp directory")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("keyless-probe-") && name.ends_with(".env"))
        .collect()
}

#[test]
fn a_sigterm_during_a_probe_kills_the_run_and_removes_the_env_file() {
    let dir = scratch("probe-file-sigterm");
    let temp = dir.join("tmp");
    std::fs::create_dir_all(&temp).expect("a private TMPDIR");
    let witness = dir.join("child-ran");

    // A vendor that never answers, behind a deadline long enough that the
    // signal is sent well inside the probe and short enough to keep this fast.
    let stub = stub_pass_cli(&dir, &Backend::Hangs);
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        format!(
            r#"{{"stores":{{"keychain":{{"enabled":false}},
                 "proton":{{"enabled":true,"binary":"{}",
                            "session_dir":"{SCOPED_SESSION_DIR}","timeout_ms":3000}}}},
                "secrets":{{"DECOY":{{"reference":"{PROTON_REFERENCE}"}}}}}}"#,
            stub.display()
        ),
    )
    .expect("write the config");

    let mut keyless = Command::new(BIN)
        .env("TMPDIR", &temp)
        .args([
            "--config",
            &config.display().to_string(),
            "--no-audit",
            "run",
            "-s",
            "DECOY",
            "--",
            "/usr/bin/touch",
            &witness.display().to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn keyless");

    // The control: the probe file must EXIST before the signal, or the
    // assertion below that it is gone proves nothing.
    let deadline = Instant::now() + Duration::from_secs(20);
    while probe_files(&temp).is_empty() {
        assert!(
            Instant::now() < deadline,
            "no probe file ever appeared in {}",
            temp.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let sent = Command::new("/bin/kill")
        .args(["-TERM", &keyless.id().to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success(), "kill could not signal keyless");

    let status = keyless.wait().expect("reap keyless");

    // The run still ends the way the caller asked it to: killed by SIGTERM,
    // and the child never started.
    assert_eq!(
        status.signal(),
        Some(nix::libc::SIGTERM),
        "keyless was not killed by the SIGTERM: {status:?}"
    );
    assert!(!witness.exists(), "the child ran after a SIGTERM");

    assert_eq!(
        probe_files(&temp),
        Vec::<String>::new(),
        "the SIGTERM left the probe env file behind"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
