//! `keyless declare` and `undeclare` through the real binary, against a
//! `security` stub: the flags, the exit codes, and the audit row.
//!
//! The rules themselves — what counts as a retarget, what is written when —
//! are tested in-process in `src/cmd/declare/tests`. This file holds what only
//! the binary can show: that clap accepts the shape the documentation gives,
//! that every invocation is recorded whatever `--no-audit` says, and that no
//! byte of the value reaches a stream or the log.

mod cli_support;
mod support;

use cli_support::{keyless, stderr_of, stdout_of};
use support::audit_rows::rows_for;
use support::keychain::{Stub, keychain_stub_config};
use support::{DECOY_VALUE, scratch};

/// The stub config, with one name already pointing at `demo`.
fn setup(tag: &str, behaviour: &Stub) -> (std::path::PathBuf, String, String) {
    let dir = scratch(tag);
    let config = keychain_stub_config(
        &dir,
        behaviour,
        r#"{"EXISTING":{"store":"keychain","account":"demo"}}"#,
    );
    let audit = dir.join("audit.jsonl");
    (
        dir,
        config.display().to_string(),
        audit.display().to_string(),
    )
}

fn declared(config: &str, name: &str) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(config).expect("read config");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("config is JSON");
    doc["secrets"].get(name).cloned()
}

#[test]
fn a_declaration_is_written_verified_and_recorded_even_under_no_audit() {
    let (_dir, config, audit) = setup("declare-recorded", &Stub::Returns(DECOY_VALUE));
    let output = keyless(&[
        "--config",
        &config,
        "--audit",
        &audit,
        "--no-audit",
        "declare",
        "NEW_NAME",
        "--store",
        "keychain",
        "--account",
        "demo-token",
        "--note",
        "a decoy",
    ]);
    let (out, err) = (stdout_of(&output), stderr_of(&output));
    assert_eq!(output.status.code(), Some(0), "stderr: {err}");
    assert!(out.starts_with("declared\tNEW_NAME\t"), "{out}");
    assert_eq!(
        declared(&config, "NEW_NAME"),
        Some(serde_json::json!({"store": "keychain", "account": "demo-token", "note": "a decoy"}))
    );

    // `--no-audit` was passed and the row is there anyway: a pointer's history
    // is answerable only from this log.
    let rows = std::fs::read_to_string(&audit).expect("the audit log was written");
    let rows = rows_for(&rows, "NEW_NAME");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["verb"], "declare");
    assert_eq!(rows[0]["decision"], "declared");
    assert_eq!(rows[0]["exit_code"], 0);
    assert_eq!(
        rows[0]["reason"],
        r#"was - now {"account":"demo-token","note":"a decoy","store":"keychain"}"#
    );

    for (label, text) in [("stdout", &out), ("stderr", &err)] {
        assert!(!text.contains(DECOY_VALUE), "{label} carried the value");
    }
    let log = std::fs::read_to_string(&audit).expect("audit");
    assert!(
        !log.contains(DECOY_VALUE),
        "the audit log carried the value"
    );
}

#[test]
fn a_retarget_is_refused_without_the_flag_and_recorded_with_both_pointers() {
    let (_dir, config, audit) = setup("declare-retarget", &Stub::Returns(DECOY_VALUE));
    let move_it = |extra: &[&str]| {
        let mut args = vec![
            "--config",
            &config,
            "--audit",
            &audit,
            "declare",
            "EXISTING",
            "--store",
            "keychain",
            "--account",
            "demo-token",
        ];
        args.extend_from_slice(extra);
        keyless(&args)
    };

    let refused = move_it(&[]);
    assert_eq!(refused.status.code(), Some(77), "{}", stderr_of(&refused));
    assert!(stdout_of(&refused).is_empty());
    assert_eq!(
        declared(&config, "EXISTING"),
        Some(serde_json::json!({"store": "keychain", "account": "demo"}))
    );

    let moved = move_it(&["--retarget"]);
    assert_eq!(moved.status.code(), Some(0), "{}", stderr_of(&moved));
    assert!(
        stdout_of(&moved)
            .lines()
            .any(|line| line == r#"was	EXISTING	{"account":"demo","store":"keychain"}"#),
        "{}",
        stdout_of(&moved)
    );

    let rows = std::fs::read_to_string(&audit).expect("audit");
    let rows = rows_for(&rows, "EXISTING");
    let decisions: Vec<&str> = rows
        .iter()
        .map(|row| row["decision"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(decisions, ["refused-retarget", "retargeted"]);
    let reason = r#"was {"account":"demo","store":"keychain"} now {"account":"demo-token","store":"keychain"}"#;
    assert_eq!(rows[1]["reason"], reason);
}

#[test]
fn an_address_the_store_does_not_hold_exits_65_and_writes_nothing() {
    let (_dir, config, audit) = setup("declare-absent", &Stub::NotFound);
    let before = std::fs::read_to_string(&config).expect("read");
    let output = keyless(&[
        "--config",
        &config,
        "--audit",
        &audit,
        "declare",
        "NEW_NAME",
        "--store",
        "keychain",
        "--account",
        "demo-token",
    ]);
    assert_eq!(output.status.code(), Some(65), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("not written"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(std::fs::read_to_string(&config).expect("read"), before);
}

#[test]
fn there_is_no_flag_a_value_fits_in() {
    // The `put` rule, for the same reason: a flag that exists gets used. Exit 2
    // is clap refusing the word, not the verb failing later for some other
    // reason.
    let (_dir, config, _audit) = setup("declare-no-value", &Stub::Returns(DECOY_VALUE));
    for flag in ["--value", "--secret", "--password", "--reference"] {
        let output = keyless(&[
            "--config",
            &config,
            "--no-audit",
            "declare",
            "NEW_NAME",
            "--store",
            "keychain",
            flag,
            "x",
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "`declare {flag}` was accepted"
        );
    }
}

#[test]
fn undeclare_removes_the_pointer_and_records_what_it_was() {
    let (dir, config, audit) = setup("undeclare", &Stub::Returns(DECOY_VALUE));
    let output = keyless(&[
        "--config",
        &config,
        "--audit",
        &audit,
        "undeclare",
        "EXISTING",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(declared(&config, "EXISTING"), None);
    assert!(dir.join("config.json.bak").exists(), "no backup was kept");
    let rows = std::fs::read_to_string(&audit).expect("audit");
    let rows = rows_for(&rows, "EXISTING");
    assert_eq!(rows[0]["decision"], "undeclared");
    assert_eq!(
        rows[0]["reason"],
        r#"was {"account":"demo","store":"keychain"} now -"#
    );
}
