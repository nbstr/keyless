//! A panic aborts, through every entry point, except inside an isolated check.
//!
//! The release profile unwinds so the hook engine can catch a panicking check
//! (`docs/adr/0006-the-binary-is-the-only-artifact.md`). Everything else in the
//! crate rests on a panic ending the process before a frame unwinds, and the
//! scrub limit in `src/secret.rs` says so. That sentence is true only while the
//! first statement of each `main` installs `keyless::panics`, and these tests
//! are what tie it to a fact: each drives a real panic through one entry point,
//! with `KEYLESS_TEST_PANIC`, and requires the process to end by SIGKILL, which
//! is how the hook ends a panic a debug build drives on purpose
//! (`keyless::panics`: macOS reports every SIGABRT). The isolated check is
//! registered by `KEYLESS_HOOK_TEST_PANICKING_CHECK=1` instead. A default panic exits 101,
//! so a hook installed late, or one that returns instead of aborting, fails
//! here.
//!
//! The trigger exists only in a debug build, so this file refuses to compile in
//! a release one rather than passing on nothing.

mod hook_support;

use std::os::unix::process::ExitStatusExt;
use std::process::Output;

use hook_support::{BIN, DAEMON, Sandbox, feed, payload};

/// How the hook ends a driven panic: see `keyless::panics`.
const SIGKILL: i32 = 9;

// The trigger exists only in a debug build; a release build of this file
// refuses to compile rather than passing on nothing.
const _: () = assert!(
    cfg!(debug_assertions),
    "KEYLESS_TEST_PANIC exists only in a debug build; run this suite without --release"
);

fn aborted(output: &Output) -> bool {
    output.status.signal() == Some(SIGKILL)
}

fn bash() -> Vec<u8> {
    payload(
        "PreToolUse",
        "Bash",
        serde_json::json!({"command": "ls"}),
        "/",
    )
}

#[test]
fn a_panic_at_the_start_of_keyless_aborts() {
    let sandbox = Sandbox::new("abort-keyless");
    let control = feed(sandbox.command(BIN, &["--version"]), b"");
    assert!(
        control.status.success(),
        "the control must run: {control:?}"
    );
    let mut command = sandbox.command(BIN, &["--version"]);
    command.env("KEYLESS_TEST_PANIC", "keyless");
    let output = feed(command, b"");
    assert!(aborted(&output), "{:?}", output.status);
    assert!(output.stdout.is_empty());
}

#[test]
fn a_panic_at_the_start_of_keylessd_aborts() {
    let sandbox = Sandbox::new("abort-keylessd");
    let control = feed(sandbox.command(DAEMON, &["--version"]), b"");
    assert!(
        !aborted(&control),
        "the control must not abort: {control:?}"
    );
    let mut command = sandbox.command(DAEMON, &["--version"]);
    command.env("KEYLESS_TEST_PANIC", "keylessd");
    let output = feed(command, b"");
    assert!(aborted(&output), "{:?}", output.status);
}

#[test]
fn a_panic_in_the_hook_engine_outside_a_check_aborts() {
    let sandbox = Sandbox::new("abort-engine");
    let control = sandbox.hook(&bash());
    assert_eq!(control.status.code(), Some(0));
    let output = sandbox.hook_with(
        &["pre-tool-use", "--agent", "claude-code"],
        &bash(),
        &[("KEYLESS_TEST_PANIC", "hook-engine")],
    );
    assert!(aborted(&output), "{:?}", output.status);
    assert!(output.stdout.is_empty(), "nothing partial reaches stdout");
}

#[test]
fn a_panicking_check_is_skipped_and_leaves_one_error_row_with_nothing_from_the_payload() {
    let sandbox = Sandbox::new("isolated-check");
    let canary = "kl-canary-7f3a9e";
    let stdin = payload(
        "PreToolUse",
        "Bash",
        serde_json::json!({"command": format!("echo {canary}")}),
        &format!("/tmp/{canary}"),
    );
    let output = sandbox.hook_with(
        &["pre-tool-use", "--agent", "claude-code"],
        &stdin,
        &[("KEYLESS_HOOK_TEST_PANICKING_CHECK", "1")],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        output.stderr.is_empty(),
        "an isolated panic writes nothing: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows = sandbox.rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row["check"], "KL-TEST-PANIC");
    assert_eq!(row["verdict"], "error");
    for field in ["tool", "session", "cwd"] {
        assert_eq!(row[field], "", "{field}");
    }
    assert!(row.get("detail").is_none());
    let log = std::fs::read_to_string(sandbox.state().join("hook-decisions.jsonl")).unwrap();
    assert!(!log.contains(canary));
}
