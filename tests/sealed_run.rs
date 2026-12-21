//! A sealed run: `keyless run --sealed` withholds the child's stdout and
//! stderr from the caller entirely, and hands back one fixed-shape line and the
//! child's exit code.
//!
//! Every property is asserted against the real binary, as a caller sees it, and
//! each that a relayed run would break has its relayed control beside it — the
//! same command without `--sealed`, showing the bytes DO reach the caller there.
//! Without the control a test of "nothing came out" passes on a child that
//! never wrote anything.

mod cli_support;
mod support;

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use cli_support::{BIN, config_with_stub, stderr_of, stdout_of};
use support::keychain::Stub;
use support::{DECOY_VALUE, scratch};

/// A config path that does not exist, so a test without `--config` never reads
/// the machine's own keyless config. A missing config adds no output.
const NO_CONFIG: &str = "/nonexistent/keyless-sealed-test/config.json";

fn command() -> Command {
    let mut command = Command::new(BIN);
    command.env("KEYLESS_CONFIG", NO_CONFIG);
    command
}

fn keyless(args: &[&str]) -> std::process::Output {
    command().args(args).output().expect("the binary must run")
}

/// The value reversed: an encoding the masker does not know, so a relayed run
/// prints it whole. What a vendor CLI's own table is to keyless — a value it
/// never saw in that form.
fn reversed(value: &str) -> String {
    value.chars().rev().collect()
}

fn injected(sealed: bool, script: &str) -> std::process::Output {
    let dir = scratch(if sealed {
        "sealed-value"
    } else {
        "relayed-value"
    });
    let config = config_with_stub(&dir, &Stub::Returns(DECOY_VALUE));
    let config = config.display().to_string();
    let mut args = vec!["--config", &config, "--no-audit", "run"];
    if sealed {
        args.push("--sealed");
    }
    args.extend(["-s", "DECOY", "--", "/bin/sh", "-c", script]);
    keyless(&args)
}

const PRINTS_IT_EVERY_WAY: &str =
    "printf '%s\\n' \"$DECOY\"; printf '%s\\n' \"$DECOY\" | rev; printf '%s\\n' \"$DECOY\" >&2";

#[test]
fn a_sealed_child_prints_nothing_the_caller_can_read_not_even_a_mask() {
    let output = injected(true, PRINTS_IT_EVERY_WAY);
    let (out, err) = (stdout_of(&output), stderr_of(&output));

    assert_eq!(out, "", "a sealed run writes nothing to stdout");
    assert!(!err.contains(DECOY_VALUE) && !out.contains(DECOY_VALUE));
    assert!(!err.contains(&reversed(DECOY_VALUE)));
    assert!(!err.contains("[keyless:"), "withheld, not redacted: {err}");
    let n = DECOY_VALUE.len() + 1;
    assert_eq!(
        err,
        format!(
            "keyless: sealed — exit 0; withheld {} bytes of stdout and {n} bytes of stderr\n",
            2 * n
        )
    );
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn control_a_relayed_run_of_the_same_child_lets_the_unmasked_form_through() {
    let output = injected(false, PRINTS_IT_EVERY_WAY);
    assert!(
        stdout_of(&output).contains(&reversed(DECOY_VALUE)),
        "the relayed control must show the leak the seal prevents"
    );
}

#[test]
fn the_child_exit_code_is_the_runs_exit_code_and_the_line_names_it() {
    let output = keyless(&[
        "--no-audit",
        "run",
        "--sealed",
        "--",
        "/bin/sh",
        "-c",
        "exit 7",
    ]);
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(
        stderr_of(&output),
        "keyless: sealed — exit 7; withheld 0 bytes of stdout and 0 bytes of stderr\n"
    );
}

/// Run the binary with `input` on its stdin.
fn with_stdin(args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary must run");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(input)
        .expect("write stdin");
    child.wait_with_output().expect("wait")
}

#[test]
fn stdin_reaches_a_sealed_child_and_its_verdict_comes_back_as_the_exit_code() {
    // The shape of setting a value that arrives on a pipe, and of checking a
    // sealed command's effect without seeing it: the comparison happens inside
    // the seal and only its exit code leaves.
    let args = [
        "--no-audit",
        "run",
        "--sealed",
        "--",
        "/bin/sh",
        "-c",
        "test \"$(cat)\" = piped-value",
    ];
    assert_eq!(with_stdin(&args, b"piped-value").status.code(), Some(0));
    assert_eq!(with_stdin(&args, b"another-value").status.code(), Some(1));
}

#[test]
fn a_descriptor_the_caller_inherited_is_closed_in_a_sealed_child() {
    let dir = scratch("sealed-fd3");
    let sealed = dir.join("sealed");
    let relayed = dir.join("relayed");
    let script = |flag: &str, file: &std::path::Path| {
        format!(
            "exec 3>'{}'; '{BIN}' --no-audit run {flag} -- /bin/sh -c 'echo through-fd3 >&3'",
            file.display()
        )
    };
    let run = |text: String| {
        Command::new("/bin/sh")
            .env("KEYLESS_CONFIG", NO_CONFIG)
            .args(["-c", &text])
            .output()
            .expect("sh runs")
    };

    let output = run(script("--sealed", &sealed));
    assert_ne!(output.status.code(), Some(0), "fd 3 must not be writable");
    assert_eq!(fs::read(&sealed).expect("file exists").len(), 0);

    run(script("", &relayed));
    assert_eq!(
        fs::read_to_string(&relayed).expect("control file"),
        "through-fd3\n",
        "control: a relayed child inherits fd 3"
    );
}

#[test]
fn a_sealed_child_runs_in_a_session_of_its_own_with_no_terminal() {
    // A session leader is its own process group leader; `/dev/tty` with no
    // controlling terminal fails. Both are read by exit code.
    let leader = keyless(&[
        "--no-audit",
        "run",
        "--sealed",
        "--",
        "/bin/sh",
        "-c",
        "[ \"$(ps -o pgid= -p $$ | tr -d ' ')\" = \"$$\" ]",
    ]);
    assert_eq!(leader.status.code(), Some(0), "{}", stderr_of(&leader));

    let control = keyless(&[
        "--no-audit",
        "run",
        "--",
        "/bin/sh",
        "-c",
        "[ \"$(ps -o pgid= -p $$ | tr -d ' ')\" = \"$$\" ]",
    ]);
    assert_eq!(
        control.status.code(),
        Some(1),
        "control: a relayed child is not"
    );

    let tty = keyless(&[
        "--no-audit",
        "run",
        "--sealed",
        "--",
        "/bin/sh",
        "-c",
        "echo x > /dev/tty",
    ]);
    assert_ne!(tty.status.code(), Some(0));
}

#[test]
fn a_grandchild_holding_the_output_open_neither_leaks_nor_hangs_the_run() {
    let started = Instant::now();
    let output = keyless(&[
        "--no-audit",
        "run",
        "--sealed",
        "--",
        "/bin/sh",
        "-c",
        "(sleep 6; echo late) & echo now",
    ]);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(stdout_of(&output), "");
    assert_eq!(
        stderr_of(&output),
        "keyless: sealed — exit 0; withheld 4 bytes of stdout and 0 bytes of stderr; a \
         process the child started still holds its output open\n"
    );
}

#[test]
fn an_unsealed_keyless_run_inside_a_sealed_one_is_withheld_too() {
    let output = keyless(&[
        "--no-audit",
        "run",
        "--sealed",
        "--",
        BIN,
        "--no-audit",
        "run",
        "--",
        "/bin/sh",
        "-c",
        "echo inner",
    ]);
    assert_eq!(stdout_of(&output), "");
    assert_eq!(
        stderr_of(&output),
        "keyless: sealed — exit 0; withheld 6 bytes of stdout and 0 bytes of stderr\n"
    );
}

#[test]
fn the_word_sealed_after_the_command_is_the_commands_argument_not_a_seal() {
    let output = keyless(&["--no-audit", "run", "--", "echo", "--sealed"]);
    assert_eq!(stdout_of(&output), "--sealed\n");
    let output = keyless(&["--no-audit", "run", "echo", "--sealed"]);
    assert_eq!(stdout_of(&output), "--sealed\n");
}

#[test]
fn a_refused_sealed_run_starts_nothing_and_prints_no_sealed_line() {
    let dir = scratch("sealed-refused");
    let config = config_with_stub(&dir, &Stub::NotFound);
    let marker = dir.join("ran");
    let output = keyless(&[
        "--config",
        &config.display().to_string(),
        "--no-audit",
        "run",
        "--sealed",
        "-s",
        "DECOY",
        "--",
        "/usr/bin/touch",
        &marker.display().to_string(),
    ]);
    assert_eq!(output.status.code(), Some(64));
    assert!(!marker.exists());
    assert!(!stderr_of(&output).contains("sealed —"));
}

#[test]
fn the_audit_row_of_a_sealed_run_says_so_and_a_relayed_row_does_not() {
    let dir = scratch("sealed-audit");
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    keyless(&["--audit", &audit_arg, "run", "--sealed", "--", "true"]);
    keyless(&["--audit", &audit_arg, "run", "--", "true"]);
    let rows = fs::read_to_string(&audit).expect("audit written");
    let rows: Vec<&str> = rows.lines().collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].contains("\"sealed\":true"), "{}", rows[0]);
    assert!(!rows[1].contains("\"sealed\""), "{}", rows[1]);
}
