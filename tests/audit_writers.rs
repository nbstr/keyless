//! Many `keyless run` processes writing one audit log, and one that cannot
//! take the log's lock.

mod cli_support;
mod support;

use std::process::{Child, Command, Stdio};

use cli_support::{BIN, config_with_stub, stderr_of};
use keyless::audit::AuditLog;
use support::keychain::Stub;
use support::{DECOY_VALUE, scratch};

const WRITERS: usize = 12;
const RUNS_EACH: usize = 8;

fn run(config: &std::path::Path, audit: &std::path::Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .arg("--config")
        .arg(config)
        .arg("--audit")
        .arg(audit)
        .args(["run", "-s", "DECOY", "--", "true"]);
    command
}

#[test]
fn parallel_runs_leave_one_row_per_line_and_a_linear_chain() {
    let dir = scratch("audit-parallel");
    let config = config_with_stub(&dir, &Stub::Returns(DECOY_VALUE));
    let audit = dir.join("audit.jsonl");

    // Each writer is a shell loop of runs, so up to WRITERS processes append at
    // any instant, each as its own process with its own open of the log.
    let script = format!(
        "i=0; while [ $i -lt {RUNS_EACH} ]; do \"$0\" --config \"$1\" --audit \"$2\" \
         run -s DECOY -- true || exit 1; i=$((i+1)); done"
    );
    let writers: Vec<Child> = (0..WRITERS)
        .map(|_| {
            Command::new("/bin/sh")
                .args(["-c", &script, BIN])
                .arg(&config)
                .arg(&audit)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn a writer")
        })
        .collect();
    for mut writer in writers {
        assert!(writer.wait().expect("wait").success(), "a run failed");
    }

    let raw = std::fs::read_to_string(&audit).expect("read the log");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), WRITERS * RUNS_EACH, "one line per run");
    let mut prev = "0".repeat(64);
    for (index, line) in lines.iter().enumerate() {
        assert_eq!(
            line.matches("{\"hash\":\"").count(),
            1,
            "line {} holds more than one row",
            index + 1
        );
        assert!(
            line.ends_with(&format!("\"prev\":\"{prev}\"}}")),
            "line {} does not chain to the line before it",
            index + 1
        );
        prev = line[9..9 + 64].to_owned();
    }
    let verified = AuditLog::new(audit).verify().expect("verify");
    assert_eq!(verified.rows, WRITERS * RUNS_EACH);
    assert!(verified.torn.is_empty(), "torn lines: {:?}", verified.torn);
}

#[test]
fn a_run_that_cannot_take_the_audit_lock_still_runs_and_says_its_row_is_missing() {
    let dir = scratch("audit-locked");
    let config = config_with_stub(&dir, &Stub::Returns(DECOY_VALUE));
    let audit = dir.join("audit.jsonl");
    let witness = dir.join("ran");

    std::fs::write(&audit, "").expect("create the log");
    let holder = std::fs::File::open(&audit).expect("open the log");
    holder.lock().expect("hold the log's lock");

    let output = Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .arg("--audit")
        .arg(&audit)
        .args(["run", "-s", "DECOY", "--", "/bin/sh", "-c"])
        .arg(format!("touch '{}'; exit 7", witness.display()))
        .output()
        .expect("run");

    assert!(witness.exists(), "the child did not run");
    assert_eq!(
        output.status.code(),
        Some(7),
        "the child's exit code was lost"
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("audit row not written"),
        "the missing row was not reported: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(&audit).expect("read"),
        "",
        "a row was written without the lock"
    );

    // The control: with the lock released, the same run writes its row.
    holder.unlock().expect("release");
    let output = run(&config, &audit).output().expect("run");
    assert!(output.status.success());
    assert_eq!(AuditLog::new(audit).verify().expect("verify").rows, 1);
}
