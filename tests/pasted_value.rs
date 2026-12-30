//! A value pasted where `-s` or a verb takes a name reaches no log and no
//! terminal.
//!
//! Every value here is a decoy, built from pieces so that none is a
//! credential-shaped literal in a published file.

#![cfg(any(target_os = "macos", keyless_force_xnu))]

mod catalogue_daemon_support;
mod support;

use keyless::audit::AuditLog;
use keyless::ipc::client::Client;
use keyless::ipc::protocol::{Reply, Request};
use keyless::shown::WITHHELD;

use catalogue_daemon_support::{
    DECOY, ONE_VAULT, daemon_over, listing_of, settle, wait_until_served,
};
use support::backend::Backend;
use support::daemon::{daemon_config, policy_allowing_self, start_daemon};
use support::keychain::{Stub, keychain_stub_config};
use support::proton::stub_pass_cli_catalogue;
use support::{keyless_command_at, scratch, write_secrets};

/// Opaque, with a letter first so that it is also a usable variable name.
fn pasted() -> String {
    ["q7Kd2Zv9Xb4T", "n8Wc1Lm6Rp3Y", "d5Hs0Jf2"].concat()
}

/// The value, its upper-case spelling — the one the catalogue looks up — and
/// the first characters of either.
fn traces() -> Vec<String> {
    let value = pasted();
    vec![
        value[..6].to_owned(),
        value.to_uppercase()[..6].to_owned(),
        value[value.len() - 6..].to_owned(),
    ]
}

fn assert_no_trace(of: &str, text: &str) {
    for trace in traces() {
        assert!(!text.contains(&trace), "{of} holds `{trace}`:\n{text}");
    }
}

struct Ran {
    code: Option<i32>,
    stderr: String,
    row: serde_json::Value,
}

/// Run the binary with an empty config and read back everything it left.
fn run(tag: &str, args: &[&str]) -> Ran {
    let dir = scratch(tag);
    let config = dir.join("config.json");
    std::fs::write(&config, "{}").expect("write the config");
    let audit = dir.join("audit.jsonl");
    let output = keyless_command_at(&dir)
        .arg("--config")
        .arg(&config)
        .arg("--audit")
        .arg(&audit)
        .args(args)
        .output()
        .expect("the binary must run");
    let raw = std::fs::read_to_string(&audit).unwrap_or_default();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_no_trace("the audit log", &raw);
    assert_no_trace("stderr", &stderr);
    let _ = std::fs::remove_dir_all(&dir);
    Ran {
        code: output.status.code(),
        stderr,
        row: raw
            .lines()
            .last()
            .map(|line| serde_json::from_str(line).expect("a row is JSON"))
            .unwrap_or_default(),
    }
}

#[test]
fn a_value_pasted_as_the_name_is_withheld_from_the_row_and_the_terminal() {
    let spec = format!("TOKEN={}", pasted());
    for (tag, flags) in [
        ("pasted-plain", vec![]),
        ("pasted-sealed", vec!["--sealed"]),
        ("pasted-require", vec!["--require"]),
    ] {
        let mut args = vec!["run"];
        args.extend(flags);
        args.extend(["-s", &spec, "--", "/usr/bin/true"]);
        let ran = run(tag, &args);
        assert_eq!(
            ran.row["unresolved"],
            serde_json::json!([WITHHELD]),
            "{tag}"
        );
        assert_eq!(ran.row["failures"][0]["name"], WITHHELD, "{tag}");
        assert!(
            ran.stderr.contains(WITHHELD),
            "{tag}: the reader is not told what happened: {}",
            ran.stderr
        );
    }
}

#[test]
fn a_value_beside_an_unusable_variable_is_withheld_and_the_variable_is_not() {
    let ran = run(
        "pasted-bad-name",
        &[
            "run",
            "-s",
            &format!("BAD-NAME={}", pasted()),
            "--",
            "/usr/bin/true",
        ],
    );
    assert_eq!(
        ran.row["unresolved"],
        serde_json::json!([format!("BAD-NAME={WITHHELD}")])
    );
    assert!(ran.stderr.contains("`BAD-NAME`"), "{}", ran.stderr);
}

#[test]
fn a_value_pasted_with_no_variable_or_as_one_is_withheld() {
    let value = pasted();
    for (tag, spec) in [
        ("pasted-bare", value.clone()),
        ("pasted-variable", format!("{value}=GITHUB_TOKEN")),
        ("pasted-unusable-bare", format!("{value}+/")),
        ("pasted-padded", format!("{value}==")),
    ] {
        run(tag, &["run", "-s", &spec, "--", "/usr/bin/true"]);
    }
}

#[test]
fn a_pasted_value_typed_again_for_the_child_is_masked_in_the_row() {
    let value = pasted();
    let ran = run(
        "pasted-twice",
        &[
            "run",
            "-s",
            &format!("BAD-NAME={value}"),
            "--",
            "/usr/bin/true",
            &format!("--token={value}"),
        ],
    );
    assert_eq!(
        ran.row["argv"][1], "--token=[keyless:withheld]",
        "{}",
        ran.row
    );
}

#[test]
fn a_pasted_value_cut_by_its_own_equals_sign_is_masked_in_the_row() {
    // Read as `<variable>=<name>`, so the value is the VARIABLE half and only
    // the other half reads like a name.
    let value = format!("{}+/", pasted());
    let ran = run(
        "pasted-variable-twice",
        &[
            "run",
            "-s",
            &format!("{value}=GITHUB_TOKEN"),
            "--",
            "/usr/bin/true",
            &format!("--token={value}"),
        ],
    );
    assert_eq!(
        ran.row["argv"][1], "--token=[keyless:withheld]",
        "{}",
        ran.row
    );
}

#[test]
fn a_listing_asked_for_a_value_does_not_repeat_it() {
    let value = pasted();
    run("pasted-items", &["items", &value]);
    run("pasted-fields", &["fields", &value]);
}

#[test]
fn a_declared_name_is_shown_whatever_it_looks_like() {
    let dir = scratch("pasted-declared");
    let name = pasted();
    let config = dir.join("config.json");
    let body = serde_json::json!({
        "stores": {"keychain": {"enabled": true, "binary": dir.join("no-such-binary"),
                                "timeout_ms":60000}},
        "secrets": {name.as_str(): {}},
    });
    std::fs::write(&config, body.to_string()).expect("write the config");
    let output = keyless_command_at(&dir)
        .arg("--config")
        .arg(&config)
        .arg("--audit")
        .arg(dir.join("audit.jsonl"))
        .args(["run", "-s", &format!("TOKEN={name}"), "--", "/usr/bin/true"])
        .output()
        .expect("the binary must run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&name),
        "a declared name was withheld: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run a verb that takes a name against a `security` stub, with a value on its
/// stdin for the verbs that read one. Returns the row and stderr.
fn verb(
    tag: &str,
    behaviour: &Stub,
    secrets: &serde_json::Value,
    args: &[&str],
) -> (serde_json::Value, String) {
    let dir = scratch(tag);
    let config = keychain_stub_config(&dir, behaviour, &secrets.to_string());
    let input = dir.join("input");
    std::fs::write(&input, "decoy-value-to-store-0001").expect("write the input");
    let audit = dir.join("audit.jsonl");
    let output = keyless_command_at(&dir)
        .arg("--config")
        .arg(&config)
        .arg("--audit")
        .arg(&audit)
        .args(args)
        .stdin(std::fs::File::open(&input).expect("open the input"))
        .output()
        .expect("the binary must run");
    let raw = std::fs::read_to_string(&audit).expect("the verb writes a row");
    let _ = std::fs::remove_dir_all(&dir);
    (
        serde_json::from_str(raw.trim()).expect("one row"),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_other_verbs_withhold_a_name_nothing_vouches_for() {
    let value = pasted();
    let pair = format!("TOKEN={value}");
    let half = format!("TOKEN={WITHHELD}");
    let declare = ["--store", "keychain", "--account", &value];
    for (tag, behaviour, args, recorded) in [
        ("verb-new", Stub::Dead, vec!["new", &value], WITHHELD),
        ("verb-put", Stub::Dead, vec!["put", &value], WITHHELD),
        (
            "verb-declare",
            Stub::NotFound,
            [&["declare", value.as_str()][..], &declare[..]].concat(),
            WITHHELD,
        ),
        (
            "verb-declare-pair",
            Stub::NotFound,
            [&["declare", pair.as_str()][..], &declare[..]].concat(),
            half.as_str(),
        ),
        (
            "verb-undeclare",
            Stub::NotFound,
            vec!["undeclare", &value],
            WITHHELD,
        ),
    ] {
        let (row, stderr) = verb(tag, &behaviour, &serde_json::json!({}), &args);
        assert_no_trace(&format!("{tag}: the row"), &row.to_string());
        assert_no_trace(&format!("{tag}: stderr"), &stderr);
        assert_eq!(row["names"], serde_json::json!([recorded]), "{tag}: {row}");
        assert!(stderr.contains("does not look like"), "{tag}: {stderr}");
    }
}

#[test]
fn a_name_really_written_declared_or_removed_is_recorded_as_it_is() {
    let name = pasted();
    let none = serde_json::json!({});
    let held = serde_json::json!({name.as_str(): {"store": "keychain"}});
    let returns = Stub::Returns("decoy-value-held-0002");
    let declare = ["declare", &name, "--store", "keychain", "--account", "demo"];
    for (tag, behaviour, secrets, args) in [
        ("kept-new", &returns, &none, &["new", &name][..]),
        ("kept-put", &returns, &none, &["put", &name][..]),
        ("kept-declare", &returns, &none, &declare[..]),
        ("kept-undeclare", &returns, &held, &["undeclare", &name][..]),
        // Declared, so a name even though the write failed.
        ("kept-put-failed", &Stub::Dead, &held, &["put", &name][..]),
    ] {
        let (row, stderr) = verb(tag, behaviour, secrets, args);
        assert_eq!(row["names"], serde_json::json!([name]), "{tag}: {stderr}");
    }
    let (row, stderr) = verb(
        "kept-misspelled",
        &returns,
        &held,
        &["undeclare", "DATABSE_URL"],
    );
    assert_eq!(row["names"], serde_json::json!(["DATABSE_URL"]));
    assert!(stderr.contains("`DATABSE_URL`"), "{stderr}");
}

#[test]
fn a_misspelled_name_is_still_shown_everywhere() {
    // The balance: hiding this would leave the reader nothing to fix.
    let ran = run(
        "pasted-misspelled",
        &["run", "-s", "TOKEN=DATABSE_URL", "--", "/usr/bin/true"],
    );
    assert_eq!(ran.row["unresolved"], serde_json::json!(["DATABSE_URL"]));
    assert_eq!(ran.row["failures"][0]["name"], "DATABSE_URL");
    assert!(ran.stderr.contains("DATABSE_URL"), "{}", ran.stderr);
    assert_ne!(ran.code, None);
}

/// A resolve request for `name`, claiming the command line a client would.
fn request_for(name: &str) -> Request {
    let mut request = Request::resolve(name);
    request.progress = false;
    request.argv = [
        "keyless",
        "run",
        "-s",
        "GOOD=DECOY",
        "-s",
        &format!("TOKEN={}", pasted()),
        "--",
        "tool",
        &format!("--token={}", pasted()),
    ]
    .iter()
    .map(|&word| word.to_owned())
    .collect();
    request
}

#[test]
fn the_daemon_neither_logs_a_pasted_value_nor_offers_names_near_it() {
    let dir = scratch("pasted-daemon");
    // A served name that begins as the value does: `nearest served names`
    // would hand its first characters back.
    let vendor = stub_pass_cli_catalogue(
        &dir,
        &Backend::Injects(DECOY),
        ONE_VAULT,
        &listing_of(&["Q7KD decoy", "decoy alpha"]),
        "{}",
    );
    let config = daemon_over(&dir, &vendor);
    let running = start_daemon(&config, policy_allowing_self());
    wait_until_served(running.socket(), "Q7KD_DECOY__PASSWORD");
    settle(&dir);

    let client = Client::new(running.socket().to_path_buf(), support::PATIENCE);
    let said = match client.request(&request_for(&pasted())) {
        Ok(Reply::Refused(said) | Reply::Failed(said)) => said,
        other => panic!("a value was treated as a name: {other:?}"),
    };
    assert_no_trace("the daemon's reply", &said);
    assert!(!said.contains("Q7KD"), "a served name near it: {said}");

    let misspelled = match client.request(&request_for("DECOY_ALHPA__PASSWORD")) {
        Ok(Reply::Refused(said)) => said,
        other => panic!("expected a refusal: {other:?}"),
    };
    assert!(
        misspelled.contains("DECOY_ALPHA__PASSWORD"),
        "an ordinary misspelling lost its nearest names: {misspelled}"
    );
    // The row of a name that is served, in the run where another was pasted.
    let served = client.request(&request_for("DECOY_ALPHA__PASSWORD"));
    assert!(matches!(served, Ok(Reply::Value(_))), "{served:?}");
    drop(running);

    let raw = std::fs::read_to_string(&config.audit).expect("the daemon's log");
    assert_no_trace("the daemon's log", &raw);
    let rows: Vec<serde_json::Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).expect("a row is JSON"))
        .collect();
    assert_eq!(rows.len(), 3, "{raw}");
    for row in &rows {
        assert_eq!(row["argv"][8], "--token=[keyless:withheld]", "{row}");
    }
    assert!(raw.contains("DECOY_ALHPA__PASSWORD"), "{raw}");
    AuditLog::new(config.audit.to_path_buf())
        .verify()
        .expect("the chain verifies");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_name_that_looks_like_a_value_still_works_when_a_store_holds_it() {
    // Withholding is about what is SAID. A store that answers settles that the
    // text is a name, so the lookup goes ahead and the log can say which.
    let dir = scratch("pasted-served");
    let config = daemon_config(&dir);
    let name = pasted();
    write_secrets(
        &config.stores.file.path,
        &[(&name, "decoy-value-held-0001")],
    );
    let running = start_daemon(&config, policy_allowing_self());
    let client = Client::new(running.socket().to_path_buf(), support::PATIENCE);
    let mut request = Request::resolve(&name);
    request.progress = false;
    assert!(matches!(client.request(&request), Ok(Reply::Value(_))));
    drop(running);
    let raw = std::fs::read_to_string(&config.audit).expect("the daemon's log");
    assert!(raw.contains(&name), "a served name was withheld: {raw}");
    let _ = std::fs::remove_dir_all(&dir);
}
