//! The deadline, at the process boundary, in both engines.
//!
//! Claude Code lets a call through when its guard outlives the entry's
//! `timeout`, so each engine refuses on its own wall clock first, at four fifths
//! of the limit its command names with `--registered-timeout`
//! (`src/hook/deadline.rs`, `hooks/keyless_hooks/deadline.py`). A call is made
//! slow by a test-only check that sleeps: `KEYLESS_HOOK_TEST_SLOW_CHECK=<ms>`,
//! which a debug `keyless` reads and `hooks/tests/slow_engine.py` reads for the
//! Python engine, so no case waits for anything near a production limit.
//!
//! The parity corpus cannot carry this case: it holds payloads, and the
//! deadline is a property of the command line and the clock. So the two engines
//! are compared here, on the same slow call: same exit, same stdout, same rows.

mod hook_support;

use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use hook_support::{BIN, Sandbox, feed, payload};
use serde_json::{Value, json};

/// The Rust engine's message. The Python engine's is held to the same bytes
/// by the comparison below, so neither is checked against a copy in this file.
fn message() -> String {
    keyless::hook::deadline::MESSAGE.to_owned()
}

fn slow_engine() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("hooks/tests/slow_engine.py")
}

fn event_arg(event: &str) -> &'static str {
    if event == "PostToolUse" {
        "post-tool-use"
    } else {
        "pre-tool-use"
    }
}

/// One run of an engine: what it printed, its rows less `ts`, and the wall time.
struct Run {
    output: Output,
    rows: Vec<Value>,
    wall: Duration,
}

fn stdout(run: &Run) -> Value {
    serde_json::from_slice(&run.output.stdout).unwrap_or(Value::Null)
}

fn rows(sandbox: &Sandbox) -> Vec<Value> {
    sandbox
        .rows()
        .into_iter()
        .map(|mut row| {
            row.as_object_mut().unwrap().remove("ts");
            row
        })
        .collect()
}

fn run(sandbox: &Sandbox, mut command: Command, stdin: &[u8]) -> Run {
    let _ = std::fs::remove_dir_all(sandbox.state());
    let began = Instant::now();
    let output = feed(
        {
            command.current_dir(env!("CARGO_MANIFEST_DIR"));
            command
        },
        stdin,
    );
    let wall = began.elapsed();
    Run {
        output,
        rows: rows(sandbox),
        wall,
    }
}

fn rust(sandbox: &Sandbox, event: &str, limit: &str, env: &[(&str, &str)], stdin: &[u8]) -> Run {
    let mut command = sandbox.command(
        BIN,
        &[
            "hook",
            event_arg(event),
            "--agent",
            "claude-code",
            "--registered-timeout",
            limit,
        ],
    );
    command.envs(env.iter().copied());
    run(sandbox, command, stdin)
}

fn python(sandbox: &Sandbox, limit: &str, env: &[(&str, &str)], stdin: &[u8]) -> Run {
    let slow = slow_engine();
    let mut command = sandbox.command("python3", &[]);
    command
        .arg(&slow)
        .args(["--registered-timeout", limit])
        .envs(env.iter().copied());
    run(sandbox, command, stdin)
}

fn bash(event: &str, command: &str) -> Vec<u8> {
    payload(event, "Bash", json!({"command": command}), "/tmp")
}

const SLOW: (&str, &str) = ("KEYLESS_HOOK_TEST_SLOW_CHECK", "30000");

/// The limit the crash cases register, in seconds.
const CRASH_LIMIT: &str = "30";

#[test]
fn a_call_slower_than_the_deadline_is_refused_after_it_and_before_the_limit() {
    let sandbox = Sandbox::new("deadline-slow");
    let done = rust(
        &sandbox,
        "PreToolUse",
        "3",
        &[SLOW],
        &bash("PreToolUse", "ls"),
    );
    assert_eq!(done.output.status.code(), Some(0), "{:?}", done.output);
    assert_eq!(
        stdout(&done),
        json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
               "permissionDecision": "deny", "permissionDecisionReason": message()}})
    );
    assert!(done.wall >= Duration::from_millis(2_400), "{:?}", done.wall);
    assert!(done.wall < Duration::from_secs(3), "{:?}", done.wall);
    let found: Vec<(Value, Value, Value)> = done
        .rows
        .iter()
        .map(|r| (r["check"].clone(), r["mode"].clone(), r["detail"].clone()))
        .collect();
    assert_eq!(
        found,
        vec![(
            json!("KL-DEADLINE"),
            json!("enforce"),
            json!({"deadline_ms": 2400})
        )]
    );
}

#[test]
fn both_engines_give_the_same_refusal_and_row_on_the_same_slow_call() {
    let sandbox = Sandbox::new("deadline-parity");
    let observe = ("KEYLESS_HOOKS_OBSERVE", "1");
    for (event, env) in [
        ("PreToolUse", &[SLOW][..]),
        ("PostToolUse", &[SLOW][..]),
        ("PreToolUse", &[SLOW, observe][..]),
    ] {
        let stdin = bash(event, "ls");
        let ours = rust(&sandbox, event, "1", env, &stdin);
        let theirs = python(&sandbox, "1", env, &stdin);
        let case = format!("{event} {env:?}");
        assert_eq!(
            ours.output.status.code(),
            theirs.output.status.code(),
            "{case}"
        );
        assert_ne!(stdout(&ours), Value::Null, "{case}: {:?}", ours.output);
        assert_eq!(stdout(&ours), stdout(&theirs), "{case}");
        assert_eq!(ours.rows, theirs.rows, "{case}");
        assert_eq!(ours.rows.len(), 1, "{case}");
    }
}

#[test]
fn a_call_judged_in_time_gets_the_verdict_it_always_got() {
    let sandbox = Sandbox::new("deadline-in-time");
    let quick = ("KEYLESS_HOOK_TEST_SLOW_CHECK", "100");
    let quiet = rust(
        &sandbox,
        "PreToolUse",
        "3",
        &[quick],
        &bash("PreToolUse", "ls"),
    );
    assert_eq!(quiet.output.status.code(), Some(0));
    assert!(quiet.output.stdout.is_empty(), "{:?}", quiet.output);
    assert!(quiet.rows.is_empty(), "{:?}", quiet.rows);

    let refused = rust(
        &sandbox,
        "PreToolUse",
        "3",
        &[quick],
        &bash("PreToolUse", "cat .env"),
    );
    let reason = stdout(&refused)["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(reason.starts_with("[KL-FILE]"), "{reason}");
    assert!(
        refused.rows.iter().all(|r| r["check"] != "KL-DEADLINE"),
        "{:?}",
        refused.rows
    );
    // And the same call with no flag at all: the old entry, unchanged.
    let mut bare = sandbox.command(BIN, &["hook", "pre-tool-use", "--agent", "claude-code"]);
    bare.current_dir(env!("CARGO_MANIFEST_DIR"));
    let plain = feed(bare, &bash("PreToolUse", "cat .env"));
    assert_eq!(plain.stdout, refused.output.stdout);
}

#[test]
fn a_crash_still_fails_open_with_the_deadline_armed() {
    // A limit far above any start-up, so the crash comes before the deadline
    // however loaded the host: at half a second the watchdog could answer
    // first, and the run then said nothing about the crash. A timer still
    // armed after the crash is made to fire anyway: the Python fixture stays
    // up until it has (`slow_engine.py`).
    let sandbox = Sandbox::new("deadline-crash");
    let crashed = rust(
        &sandbox,
        "PreToolUse",
        CRASH_LIMIT,
        &[("KEYLESS_TEST_PANIC", "hook-engine")],
        &bash("PreToolUse", "cat .env"),
    );
    // Killed by a signal: not exit 2, so the agent lets the call through, and nothing on
    // stdout for it to read, the watchdog included.
    assert_eq!(crashed.output.status.code(), None, "{:?}", crashed.output);
    assert!(crashed.output.stdout.is_empty(), "{:?}", crashed.output);
    assert!(
        crashed.rows.iter().all(|r| r["check"] != "KL-DEADLINE"),
        "{:?}",
        crashed.rows
    );

    let python_crash = python(
        &sandbox,
        CRASH_LIMIT,
        &[("KEYLESS_HOOK_TEST_CRASH", "raise")],
        &bash("PreToolUse", "ls"),
    );
    assert_eq!(
        python_crash.output.status.code(),
        Some(3),
        "{:?}",
        python_crash.output
    );
    assert!(
        python_crash.output.stdout.is_empty(),
        "{:?}",
        python_crash.output
    );
}
