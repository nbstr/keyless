//! KL-VAULT and KL-RUNNER on whole calls, and the tables under them. Expected
//! answers are Python's `vault_cli.run` and `vendor_runner.run`.

use serde_json::{Value, json};

use super::table::Table;
use super::{vault_cli, vendor_runner};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::Raised;
use crate::hook::vaultscan::tests::bash_in;
use crate::hook::verdict::Opinion;

/// The store whose `totp generate` row takes a secret as an operand, named
/// once so no line here reads as a command to follow.
const PASS_CLI: &str = "pass-cli";

fn bash(cmd: &str) -> Call {
    bash_in(cmd, "")
}

fn with(key: &str, rows: Value) -> Config {
    let mut cfg = Config::default();
    let list = rows.as_array().unwrap().clone();
    match key {
        "vault_verbs" => cfg.vault_verbs = list,
        "vendor_runners" => cfg.vendor_runners = list,
        _ => panic!("{key}"),
    }
    cfg
}

/// `(message, detail)` of a deny, or `None` for silence.
fn vault(cmd: &str, cfg: &Config) -> Option<(String, Value)> {
    match vault_cli::run(&bash(cmd), cfg).unwrap() {
        Some(Opinion::Deny { message, detail }) => Some((message, Value::Object(detail))),
        None => None,
        other => panic!("{cmd:?}: {other:?}"),
    }
}

fn runner(cmd: &str, cfg: &Config) -> Option<(String, Value)> {
    match vendor_runner::run(&bash(cmd), cfg).unwrap() {
        Some(Opinion::Deny { message, detail }) => Some((message, Value::Object(detail))),
        None => None,
        other => panic!("{cmd:?}: {other:?}"),
    }
}

fn denied(cmd: &str) -> bool {
    vault(cmd, &Config::default()).is_some()
}

// ── KL-VAULT ────────────────────────────────────────────────────────────────

#[test]
fn a_print_verb_is_refused_and_its_harmless_sibling_is_not() {
    let (message, detail) = vault("op read op://v/i/f", &Config::default()).unwrap();
    assert!(message.starts_with("[KL-VAULT] `op read op://v/i/f` prints a plaintext credential"));
    assert_eq!(
        detail,
        json!({"binary": "op", "pattern": r"^(read|inject)\b"})
    );
    assert!(!denied("op item list"));
    assert!(denied("op item get x"));
    assert!(denied("infisical secrets"));
    assert!(!denied("infisical secrets folders get"));
    assert!(!denied("infisical secrets --help"));
    assert!(!denied("git commit -m 'op read x'"));
}

#[test]
fn a_flag_condition_is_read_off_the_raw_arguments() {
    assert!(!denied("security find-generic-password -s svc"));
    assert!(denied("security find-generic-password -s svc -w"));
    assert!(denied("security find-generic-password -gs svc"));
    assert!(!denied("aws ssm get-parameter --name n"));
    assert!(denied("aws ssm get-parameter --name n --with-decryption"));
    assert!(!denied("kubectl get secret db -o name"));
    assert!(denied("kubectl get secret db -o yaml"));
    assert!(denied("kubectl get secret db -ojson"));
}

#[test]
fn a_lookahead_row_compiles_and_decides() {
    assert!(denied("pass show email/x"));
    assert!(denied("pass email/x"));
    assert!(!denied("pass ls"));
    assert!(!denied("pass insert x"));
    assert!(!denied("gopass sync"));
}

#[test]
fn the_message_shows_two_words_of_the_path_and_never_an_operand() {
    let (message, _) = vault(
        &format!("{PASS_CLI} totp generate DECOYBASE32SECRET"),
        &Config::default(),
    )
    .unwrap();
    assert!(
        message.contains(&format!("`{PASS_CLI} totp generate`")),
        "{message}"
    );
    assert!(!message.contains("DECOYBASE32SECRET"));
}

#[test]
fn a_row_alternative_is_offered_unless_it_is_a_runner() {
    let (message, _) = vault("claude mcp get x", &Config::default()).unwrap();
    assert!(
        message.contains("prints no value:\n    claude mcp list\n\n"),
        "{message}"
    );
    let cfg = with(
        "vault_verbs",
        json!([["zetavault", r"^get\b", " infisical run -- <cmd> ", null]]),
    );
    let (message, _) = vault("zetavault get x", &cfg).unwrap();
    assert!(!message.contains("prints no value"), "{message}");
    let cfg = with(
        "vault_verbs",
        json!([["acmevault", r"^get\b", " acmevault list ", null]]),
    );
    let (message, _) = vault("acmevault get x", &cfg).unwrap();
    assert!(
        message.contains("prints no value:\n    acmevault list\n\n"),
        "{message}"
    );
    let cfg = with("vault_verbs", json!([["acmevault", r"^get\b", 7, null]]));
    assert!(
        !vault("acmevault get x", &cfg)
            .unwrap()
            .0
            .contains("prints no value")
    );
}

// ── the tables ──────────────────────────────────────────────────────────────

#[test]
fn a_row_that_does_not_compile_or_is_short_is_skipped_alone() {
    let cfg = with(
        "vault_verbs",
        json!([
            ["op", "([unclosed", "x", null],
            ["op"],
            "op",
            ["op", r"^read\b", "", "(bad"],
            ["op", r"^read\b", "", null]
        ]),
    );
    let (_, detail) = vault("op read x", &cfg).unwrap();
    assert_eq!(detail["pattern"], r"^read\b");
    let cfg = with("vault_verbs", json!([["op", "([unclosed", "x", null]]));
    assert!(vault("op read x", &cfg).is_none());
}

#[test]
fn a_row_python_could_not_build_fails_the_check_on_every_call() {
    let raises = |rows: Value| vault_cli::run(&bash("ls"), &with("vault_verbs", rows)).is_err();
    assert!(raises(json!([["op", 5, "", null]])));
    assert!(raises(json!([["op", "^x", "", true]])));
    assert!(raises(json!([[["op"], "^x", "", null]])));
    // A pattern that does not compile is skipped before either is looked at.
    assert!(!raises(json!([["op", "(", "", true]])));
    assert!(!raises(json!([[["op"], "(", "", null]])));
    assert!(!raises(json!([[["op"], "^x", "", "("]])));
    assert!(!raises(json!([[5, "^x", "", 0]])));
    let err = vendor_runner::run(
        &bash("op run"),
        &with("vendor_runners", json!([["op", null]])),
    );
    assert!(matches!(err, Err(Raised(_))));
    // The runner table is built only once there is an act to look up.
    assert!(
        vendor_runner::run(&bash("  "), &with("vendor_runners", json!([["op", null]]))).is_ok()
    );
}

#[test]
fn a_runner_hit_on_an_empty_pattern_is_no_hit_and_ends_the_lookup() {
    let rows = json!([["op", ""], ["op", r"^run\b"]]);
    let t = Table::runners(rows.as_array().unwrap()).unwrap();
    assert_eq!(t.hit("op", "run").unwrap(), Some(""));
    assert!(runner("op run -- x", &with("vendor_runners", rows)).is_none());
}

#[path = "runner_tests.rs"]
mod runner_tests;

#[path = "bounds_tests.rs"]
mod bounds_tests;

#[path = "remedy_tests.rs"]
mod remedy_tests;
