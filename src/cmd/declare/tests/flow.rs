//! A declaration is written only once the store has answered with a value.

use serde_json::json;

use super::super::undeclare;
use super::{Answer, BASE, DECOY, config_at, declared, on_disk, run, scratch};

const DEMO: [(&str, Option<&str>); 1] = [("account", Some("demo-token"))];

#[test]
fn a_new_name_is_verified_against_its_new_address_then_written() {
    let dir = scratch("new-name");
    let config = config_at(&dir, BASE);
    let ran = run(&config, "NEW_NAME", &DEMO, &[], false, Answer::Value(DECOY));

    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    assert_eq!(ran.outcome.decision, "declared");
    // The store was asked once, about the declaration being written — not about
    // whatever the file said before, which declared nothing for this name.
    assert_eq!(
        ran.asked,
        vec![Some(
            r#"{"store":"keychain","account":"demo-token"}"#.to_owned()
        )]
    );
    assert_eq!(
        declared(&config, "NEW_NAME"),
        Some(json!({"store": "keychain", "account": "demo-token"}))
    );
    let first = ran.out.lines().next().unwrap_or_default();
    assert!(first.starts_with("declared\tNEW_NAME\t"), "{}", ran.out);
    assert!(
        ran.out
            .lines()
            .any(|line| line.starts_with("verified\tNEW_NAME\tkeychain")),
        "{}",
        ran.out
    );
}

#[test]
fn nothing_outside_the_one_name_is_touched() {
    // `Config` drops keys it does not know. A write round-tripped through it
    // would delete the later store section and the later top-level key; this
    // edit is made on the document, so both survive, and so does the other name.
    let dir = scratch("untouched");
    let config = config_at(&dir, BASE);
    let before = on_disk(&config);
    let ran = run(&config, "NEW_NAME", &DEMO, &[], false, Answer::Value(DECOY));
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);

    let mut after = on_disk(&config);
    let added = after["secrets"]
        .as_object_mut()
        .and_then(|secrets| secrets.remove("NEW_NAME"));
    assert!(added.is_some(), "the name was not written");
    assert_eq!(after, before, "the write moved something besides NEW_NAME");
}

#[test]
fn the_value_never_reaches_either_stream() {
    let dir = scratch("no-value");
    let config = config_at(&dir, BASE);
    let ran = run(&config, "NEW_NAME", &DEMO, &[], false, Answer::Value(DECOY));
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    for (stream, text) in [("stdout", &ran.out), ("stderr", &ran.notes)] {
        assert!(!text.contains(DECOY), "{stream} carried the value: {text}");
    }
    let row = format!("{:?}", ran.outcome);
    assert!(!row.contains(DECOY), "the audit outcome carried it: {row}");
}

#[test]
fn an_address_the_store_does_not_hold_is_not_written() {
    for (answer, code, decision) in [
        (Answer::Absent, 65, "refused-absent"),
        // A blank field is not a credential, and a pointer at one would inject
        // an empty variable that reads as a broken login later.
        (Answer::Value(""), 65, "refused-empty"),
        // The store could not say. Nothing was learned, so nothing is written.
        (Answer::Fails, 69, "unverified"),
    ] {
        let dir = scratch(decision);
        let config = config_at(&dir, BASE);
        let ran = run(&config, "NEW_NAME", &DEMO, &[], false, answer);
        assert_eq!(ran.outcome.exit_code, code, "{decision}: {}", ran.notes);
        assert_eq!(ran.outcome.decision, decision);
        assert_eq!(
            std::fs::read_to_string(&config).expect("read"),
            BASE,
            "{decision}: the file changed"
        );
        assert!(ran.out.is_empty(), "{decision}: {}", ran.out);
        assert!(
            !dir.join("config.json.bak").exists(),
            "{decision}: a backup was written for a write that did not happen"
        );
    }
}

#[test]
fn under_the_daemon_and_over_a_config_that_does_not_load_nothing_is_written() {
    for (label, body) in [
        (
            "daemon",
            r#"{"stores":{"daemon":{"enabled":true}},"secrets":{}}"#,
        ),
        // `enabled` retyped: valid JSON the loader refuses, so every name in
        // it is already unreadable.
        ("does-not-load", r#"{"stores":{"keychain":{"enabled":1}}}"#),
        ("not-json", "{ this is not json"),
    ] {
        let dir = scratch(label);
        let config = config_at(&dir, body);
        let ran = run(&config, "NEW_NAME", &DEMO, &[], false, Answer::Value(DECOY));
        assert_eq!(ran.outcome.exit_code, 78, "{label}: {}", ran.notes);
        assert!(ran.asked.is_empty(), "{label}: a store was asked");
        assert_eq!(std::fs::read_to_string(&config).expect("read"), body);
    }
}

#[test]
fn the_first_declaration_creates_the_file() {
    let dir = scratch("first");
    let config = dir.join("nested").join("config.json");
    let ran = run(&config, "NEW_NAME", &DEMO, &[], false, Answer::Value(DECOY));
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    assert!(declared(&config, "NEW_NAME").is_some());
    assert!(
        !ran.out.contains("backup\t"),
        "there was nothing to back up: {}",
        ran.out
    );
}

#[test]
fn undeclare_removes_one_name_and_refuses_one_that_is_not_there() {
    let dir = scratch("undeclare");
    let config = config_at(&dir, BASE);
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let outcome = undeclare(&config, "EXISTING", &mut out, &mut notes).expect("writers");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(declared(&config, "EXISTING"), None);
    assert_eq!(
        outcome.was.as_deref(),
        Some(r#"{"account":"demo","note":"kept","store":"keychain"}"#)
    );
    assert_eq!(on_disk(&config)["a-later-key"], json!(true));

    let again = undeclare(&config, "EXISTING", &mut out, &mut notes).expect("writers");
    assert_eq!(again.exit_code, 65);
    assert_eq!(again.decision, "refused-absent");
}
