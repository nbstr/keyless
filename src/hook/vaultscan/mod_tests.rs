//! The scan both vault gates read. Expected answers are Python's
//! `vaultscan.py` on the same command.

use serde_json::{Value, json};

use super::{Act, is_help, scan, verb_path};
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;

pub(crate) fn bash_in(cmd: &str, cwd: &str) -> Call {
    Call {
        event: Event::PreToolUse,
        tool: "Bash".into(),
        kind: ToolKind::Shell,
        input: json!({ "command": cmd }).as_object().unwrap().clone(),
        command: cmd.into(),
        file_path: String::new(),
        content: String::new(),
        cwd: cwd.into(),
        session_id: String::new(),
        permission_mode: String::new(),
        response: Value::Null,
    }
}

/// `(head, path)` of every act `cmd` runs.
fn acts(cmd: &str) -> Vec<(String, String)> {
    scan(&bash_in(cmd, ""), &Config::default())
        .unwrap()
        .acts
        .into_iter()
        .map(|Act { head, path, .. }| (head, path))
        .collect()
}

fn has(cmd: &str, head: &str, path: &str) -> bool {
    acts(cmd).iter().any(|(h, p)| h == head && p == path)
}

#[test]
fn a_verb_path_is_the_leading_flag_free_run_of_words() {
    assert_eq!(
        verb_path("secrets folders get --env=prod --path=/"),
        "secrets folders get"
    );
    assert_eq!(
        verb_path("secrets --env=prod folders get"),
        "secrets folders get"
    );
    assert_eq!(verb_path("secrets --recursive get X"), "secrets");
    assert_eq!(verb_path("'item' \"get\" x"), "item get x");
    assert_eq!(verb_path(""), "");
}

#[test]
fn help_is_a_help_flag_anywhere_or_a_leading_help_word() {
    assert!(is_help("secrets --help"));
    assert!(is_help("-h"));
    assert!(is_help("--env=x help secrets"));
    assert!(is_help("secrets '-?'"));
    assert!(!is_help("secrets get --helpful"));
    assert!(!is_help("get helpme"));
}

#[test]
fn every_statement_the_call_runs_is_an_act_and_help_is_dropped() {
    assert!(has("cd /x && op read op://a/b", "op", "read op://a/b"));
    assert!(has("echo \"$(sh -c 'op read x')\"", "op", "read x"));
    assert!(!has("infisical secrets --help", "infisical", "secrets"));
    assert!(
        acts("git commit -m 'use op read'")
            .iter()
            .all(|(h, _)| h == "git")
    );
}

#[test]
fn a_keyless_child_an_alias_and_a_literal_variable_are_followed() {
    assert!(has(
        "keyless run -s X -- infisical run -- env",
        "infisical",
        "run"
    ));
    assert!(has(
        "keyless --config c run -s X infisical run",
        "infisical",
        "run"
    ));
    assert!(!has("keyless items infisical run", "infisical", "run"));
    assert!(has("alias s='op read x'; s", "op", "read x"));
    assert!(has("V=op; $V read x", "op", "read x"));
}

#[test]
fn kubectl_is_read_through_its_own_path_and_porter_keeps_its_act() {
    assert!(has(
        "kubectl -n p get secret db -o yaml",
        "kubectl",
        "get secret db"
    ));
    assert!(has(
        "T=secret; kubectl get $T db",
        "kubectl",
        "get secret db"
    ));
    assert!(has(
        "porter kubectl -- get secret x",
        "kubectl",
        "get secret x"
    ));
    assert!(has("porter kubectl -- get secret x", "porter", "kubectl"));
    assert!(acts("kubectl --help").is_empty());
    assert_eq!(
        acts("kubectl get pod x"),
        [("kubectl".to_owned(), "get pod x".to_owned())]
    );
}

#[test]
fn only_a_pre_tool_use_bash_call_is_scanned() {
    let mut call = bash_in("op read x", "");
    call.tool = "Shell".into();
    assert!(scan(&call, &Config::default()).unwrap().acts.is_empty());
    let mut call = bash_in("op read x", "");
    call.event = Event::PostToolUse;
    assert!(scan(&call, &Config::default()).unwrap().acts.is_empty());
    assert!(acts("   ").is_empty());
}

#[test]
fn a_function_a_script_defines_is_not_the_binary_of_its_name() {
    let dir = std::env::temp_dir().join(format!("kl-vaultscan-fn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("v.sh"),
        "pass() { echo ok; }\npass \"suite size\"\ncommand pass show x\n",
    )
    .unwrap();
    let cwd = dir.to_str().unwrap();
    let found = scan(&bash_in("bash v.sh", cwd), &Config::default()).unwrap();
    let pass: Vec<&str> = found
        .acts
        .iter()
        .filter(|a| a.head == "pass")
        .map(|a| a.path.as_str())
        .collect();
    assert_eq!(pass, ["show x"], "only `command pass` reaches the binary");
    assert!(
        found
            .acts
            .iter()
            .all(|a| a.head != "pass" || a.origin.is_some())
    );
    // In the tool call itself a function definition shields nothing.
    assert!(has("pass() { :; }; pass show x", "pass", "show x"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_function_pattern_compiles() {
    assert!(super::functions::pattern().is_some());
}

/// Runs `body` on its own thread and fails when it has not answered within
/// two minutes: a scan that never answers is a hook that lets the call
/// through, and a test that waits for it would only hang.
pub(crate) fn within(body: fn()) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        body();
        let _ = tx.send(());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(120)) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("no answer within 120 s"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the body panicked"),
    }
}

#[path = "sealed_tests.rs"]
mod sealed_tests;

#[path = "bounds_tests.rs"]
mod bounds_tests;

/// A lab holding `k.sh`, which runs `op read op://a/b`, beside an empty `sub`.
fn lab_beside_sub(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("kl-vaultscan-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("k.sh"), "op read op://a/b\n").unwrap();
    dir
}

fn reads_k(cmd: &str, cwd: &str) -> bool {
    scan(&bash_in(cmd, cwd), &Config::default())
        .unwrap()
        .acts
        .iter()
        .any(|a| a.head == "op" && a.path == "read op://a/b" && a.origin.is_some())
}

#[test]
fn a_text_nested_after_a_cd_is_read_where_it_runs() {
    let dir = lab_beside_sub("cd");
    let cwd = dir.to_str().unwrap();
    for cmd in [
        "cd sub && bash -c 'bash ../k.sh'",
        "cd sub; sh -c 'sh ../k.sh'",
        "cd sub && echo \"$(bash ../k.sh)\"",
        "bash -c 'bash ../k.sh'; cd sub && bash -c 'bash ../k.sh'",
        "cd sub && keyless run -s A -- bash ../k.sh",
        "cd sub && alias k='bash ../k.sh'",
        "cd sub && echo 'bash ../k.sh' | sh",
        "cd sub && eval \"$(echo 'bash ../k.sh')\"",
    ] {
        assert!(reads_k(cmd, cwd), "{cmd}");
    }
    // `&&` runs the string only in `sub`, and `k.sh` is beside it.
    assert!(!reads_k("cd sub && bash -c 'bash k.sh'", cwd));
    assert!(!reads_k("cd sub && echo 'bash k.sh' | sh", cwd));
    assert!(!reads_k("cd sub && keyless run -s A -- bash k.sh", cwd));
    std::fs::remove_dir_all(&dir).unwrap();
}
