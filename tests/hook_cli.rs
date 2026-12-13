//! `keyless hook` as an agent runs it: exit code, stdout shape, stderr, and what
//! it does not touch.
//!
//! The contract, from `docs/adr/0006-the-binary-is-the-only-artifact.md`: one
//! payload in, at most one JSON object out, exit 0, never exit 2, never
//! `allow`. The engine's rules are tested in process against test-only checks
//! (`src/hook/engine_tests.rs`); these hold the process boundary. Where a test
//! needs a check to fire, it registers the debug build's test-only panicking
//! check with `KEYLESS_HOOK_TEST_PANICKING_CHECK=1`, whose `error` row is observable.

mod hook_support;

use hook_support::{Sandbox, payload};
use serde_json::{Value, json};

fn exit_zero_and_silent(output: &std::process::Output, case: &str) {
    assert_eq!(output.status.code(), Some(0), "{case}: {output:?}");
    assert!(
        output.stdout.is_empty(),
        "{case}: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn a_call_no_check_fires_on_exits_zero_with_nothing_on_either_stream() {
    let sandbox = Sandbox::new("cli-quiet");
    for (tool, input) in [
        ("Bash", json!({"command": "git status --short"})),
        (
            "Write",
            json!({"file_path": "/tmp/a.ts", "content": "export const x = 1;\n"}),
        ),
        ("Read", json!({"file_path": "/tmp/a.ts"})),
    ] {
        let output = sandbox.hook(&payload("PreToolUse", tool, input, "/"));
        exit_zero_and_silent(&output, tool);
        assert!(output.stderr.is_empty(), "{tool}");
    }
    let post = sandbox.hook_with(
        &["post-tool-use", "--agent", "claude-code"],
        &payload("PostToolUse", "Bash", json!({"command": "ls"}), "/"),
        &[],
    );
    exit_zero_and_silent(&post, "post-tool-use");
}

#[test]
fn a_payload_that_is_not_one_gets_no_opinion() {
    let sandbox = Sandbox::new("cli-garbage");
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    let cases: [(&str, &[u8]); 8] = [
        ("empty", b""),
        ("whitespace", b"  \n"),
        ("truncated", b"{\"hook_event_name\": \"PreToolUse\""),
        ("a list", b"[1, 2]"),
        ("a string", b"\"PreToolUse\""),
        ("not utf-8", b"\xff\xfe\x00"),
        ("nested", deep.as_bytes()),
        (
            "the other event",
            br#"{"hook_event_name": "PostToolUse", "tool_name": "Bash"}"#,
        ),
    ];
    for (case, stdin) in cases {
        let output = sandbox.hook(stdin);
        exit_zero_and_silent(&output, case);
    }
}

#[test]
fn a_command_line_it_cannot_use_is_no_opinion_and_one_stderr_line() {
    let sandbox = Sandbox::new("cli-args");
    let stdin = payload("PreToolUse", "Bash", json!({"command": "ls"}), "/");
    let cases: [(&[&str], &str); 5] = [
        (&["pre-tool-use", "--agent", "codex"], "codex"),
        (&["pre-tool-use"], "--agent is required"),
        (&["--agent", "claude-code"], "no event given"),
        (
            &["PreToolUse", "--agent", "claude-code"],
            "`PreToolUse` is not an event",
        ),
        (
            &["pre-tool-use", "--agent", "claude-code", "--bogus"],
            "`--bogus`",
        ),
    ];
    for (args, named) in cases {
        let output = sandbox.hook_with(args, &stdin, &[]);
        exit_zero_and_silent(&output, named);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.lines().count(), 1, "{named}: {stderr}");
        assert!(stderr.contains(named), "{named}: {stderr}");
    }
}

#[test]
fn the_hook_touches_neither_the_cli_config_nor_the_audit_log() {
    let sandbox = Sandbox::new("cli-untouched");
    // A config the CLI would warn about, and an audit path it would create.
    std::fs::write(sandbox.root.join("config.json"), "{ not json").unwrap();
    let output = sandbox.hook(&payload(
        "PreToolUse",
        "Bash",
        json!({"command": "ls"}),
        "/",
    ));
    exit_zero_and_silent(&output, "untouched");
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let files = sandbox.files();
    assert_eq!(
        files,
        vec![std::path::PathBuf::from("config.json")],
        "{files:?}"
    );
}

#[test]
fn the_disable_switch_and_the_enabled_key_turn_it_off() {
    let sandbox = Sandbox::new("cli-off");
    let stdin = payload("PreToolUse", "Bash", json!({"command": "ls"}), "/");
    let args = ["pre-tool-use", "--agent", "claude-code"];
    // The test-only panicking check is what makes "off" observable: on, it
    // leaves a row; off, nothing runs and nothing is written.
    let on = sandbox.hook_with(&args, &stdin, &[("KEYLESS_HOOK_TEST_PANICKING_CHECK", "1")]);
    exit_zero_and_silent(&on, "control");
    assert_eq!(sandbox.rows().len(), 1, "the control must leave a row");
    let off = sandbox.hook_with(
        &args,
        &stdin,
        &[
            ("KEYLESS_HOOK_TEST_PANICKING_CHECK", "1"),
            ("KEYLESS_HOOKS_DISABLE", "1"),
        ],
    );
    exit_zero_and_silent(&off, "disabled");
    std::fs::write(sandbox.root.join("hooks.json"), r#"{"enabled": false}"#).unwrap();
    let off = sandbox.hook_with(&args, &stdin, &[("KEYLESS_HOOK_TEST_PANICKING_CHECK", "1")]);
    exit_zero_and_silent(&off, "enabled false");
    assert_eq!(sandbox.rows().len(), 1, "a disabled engine ran a check");
}

#[test]
fn the_project_file_cannot_turn_it_off() {
    let sandbox = Sandbox::new("cli-project");
    let project = sandbox.root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join(".keyless-hooks.json"), r#"{"enabled": false}"#).unwrap();
    let stdin = payload(
        "PreToolUse",
        "Bash",
        json!({"command": "ls"}),
        project.to_str().unwrap(),
    );
    let output = sandbox.hook_with(
        &["pre-tool-use", "--agent", "claude-code"],
        &stdin,
        &[("KEYLESS_HOOK_TEST_PANICKING_CHECK", "1")],
    );
    exit_zero_and_silent(&output, "project");
    let rows: Vec<Value> = sandbox.rows();
    assert_eq!(rows.len(), 1, "the engine must still run: {rows:?}");
}
