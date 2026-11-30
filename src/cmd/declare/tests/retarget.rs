//! Moving a name already declared is never silent.

use serde_json::json;

use super::{Answer, BASE, DECOY, config_at, declared, run, run_on, scratch};

#[test]
fn moving_a_declared_name_is_refused_without_the_flag_and_names_both_pointers() {
    let dir = scratch("retarget-refused");
    let config = config_at(&dir, BASE);
    let ran = run(
        &config,
        "EXISTING",
        &[("account", Some("demo-token"))],
        &[],
        false,
        Answer::Value(DECOY),
    );
    assert_eq!(ran.outcome.exit_code, 77, "{}", ran.notes);
    assert_eq!(ran.outcome.decision, "refused-retarget");
    assert!(ran.asked.is_empty(), "a refused retarget read the store");
    assert_eq!(std::fs::read_to_string(&config).expect("read"), BASE);
    let was = r#"was  {"account":"demo","note":"kept","store":"keychain"}"#;
    let now = r#"now  {"account":"demo-token","note":"kept","store":"keychain"}"#;
    assert!(ran.notes.contains(was), "{}", ran.notes);
    assert!(ran.notes.contains(now), "{}", ran.notes);
    assert!(ran.notes.contains("--retarget"), "{}", ran.notes);
}

#[test]
fn with_the_flag_the_move_is_verified_written_and_both_pointers_printed() {
    let dir = scratch("retarget-allowed");
    let config = config_at(&dir, BASE);
    let ran = run(
        &config,
        "EXISTING",
        &[("account", Some("demo-token"))],
        &[],
        true,
        Answer::Value(DECOY),
    );
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    assert_eq!(ran.outcome.decision, "retargeted");
    assert_eq!(ran.asked.len(), 1, "the new address was not checked");
    assert_eq!(
        declared(&config, "EXISTING"),
        // The note was not repeated, so it is carried; the account moved.
        Some(json!({"store": "keychain", "account": "demo-token", "note": "kept"}))
    );
    let lines: Vec<&str> = ran.out.lines().collect();
    assert!(
        lines[0].starts_with("retargeted\tEXISTING\t"),
        "{}",
        ran.out
    );
    assert_eq!(
        lines[1],
        r#"was	EXISTING	{"account":"demo","note":"kept","store":"keychain"}"#
    );
    // The previous file is kept, byte for byte.
    assert_eq!(
        std::fs::read_to_string(dir.join("config.json.bak")).expect("a backup"),
        BASE
    );
}

#[test]
fn the_flag_does_not_admit_a_move_the_store_cannot_answer() {
    let dir = scratch("retarget-absent");
    let config = config_at(&dir, BASE);
    let ran = run(
        &config,
        "EXISTING",
        &[("account", Some("demo-token"))],
        &[],
        true,
        Answer::Absent,
    );
    assert_eq!(ran.outcome.exit_code, 65, "{}", ran.notes);
    assert_eq!(std::fs::read_to_string(&config).expect("read"), BASE);
}

#[test]
fn a_new_field_on_the_same_proton_item_is_a_retarget() {
    // The shape that prompted the verb: one item, the wrong field of it.
    let body = r#"{"stores":{"proton":{"enabled":true}},
        "secrets":{"DEMO_KEY":{"store":"proton","vault":"Personal","item":"demo api key",
                               "field":"password"}}}"#;
    let coordinates = [
        ("vault", Some("Personal")),
        ("item", Some("demo api key")),
        ("field", Some("API Key")),
    ];
    let dir = scratch("same-item-field");
    let config = config_at(&dir, body);
    let refused = run_on(
        "proton",
        &config,
        "DEMO_KEY",
        &coordinates,
        &[],
        false,
        Answer::Value(DECOY),
    );
    assert_eq!(refused.outcome.exit_code, 77, "{}", refused.notes);

    let moved = run_on(
        "proton",
        &config,
        "DEMO_KEY",
        &coordinates,
        &[],
        true,
        Answer::Value(DECOY),
    );
    assert_eq!(moved.outcome.exit_code, 0, "{}", moved.notes);
    assert_eq!(
        declared(&config, "DEMO_KEY").and_then(|entry| entry.get("field").cloned()),
        Some(json!("API Key"))
    );
}

#[test]
fn a_label_alone_needs_no_flag_and_reads_nothing() {
    let dir = scratch("relabel");
    let config = config_at(&dir, BASE);
    let ran = run(
        &config,
        "EXISTING",
        &[("account", Some("demo"))],
        &[("note", Some("another sentence"))],
        false,
        Answer::Value(DECOY),
    );
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    assert_eq!(ran.outcome.decision, "relabelled");
    // The value is read from exactly where it was, so there is nothing new to
    // prove — and against Proton, a read is a permanent off-machine entry.
    assert!(ran.asked.is_empty(), "a relabel read the store");
    assert_eq!(
        declared(&config, "EXISTING"),
        Some(json!({"store": "keychain", "account": "demo", "note": "another sentence"}))
    );

    // The same command again changes nothing and writes nothing.
    let backup = std::fs::read(dir.join("config.json.bak")).expect("backup");
    let again = run(
        &config,
        "EXISTING",
        &[("account", Some("demo"))],
        &[("note", Some("another sentence"))],
        false,
        Answer::Value(DECOY),
    );
    assert_eq!(again.outcome.decision, "unchanged");
    assert_eq!(
        std::fs::read(dir.join("config.json.bak")).expect("backup"),
        backup,
        "an unchanged declaration rewrote the file"
    );
}
