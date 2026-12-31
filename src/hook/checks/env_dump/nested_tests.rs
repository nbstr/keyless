//! KL-ENV one layer in. Expected verdicts are Python's `env_dump.run` on the
//! same command in the same tree.

use serde_json::{Value, json};

use super::super::decide;
use crate::hook::checks::test_support::{Scratch, call};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::Host;
use crate::hook::verdict::Opinion;

fn kl_env(cmd: &str, cwd: &str) -> Option<Opinion> {
    let c = call(Event::PreToolUse, "Bash", &json!({"command": cmd}), cwd);
    decide(&c, &Config::default(), &Host::from_process()).unwrap()
}

/// The deny's message and its detail.
fn denied(cmd: &str, cwd: &str) -> (String, Value) {
    match kl_env(cmd, cwd) {
        Some(Opinion::Deny { message, detail }) => (message, Value::Object(detail)),
        other => panic!("{cmd:?}: expected a deny, got {other:?}"),
    }
}

#[test]
fn a_dump_a_local_shell_prints_is_refused_and_one_captured_is_not() {
    let dir = Scratch::new();
    for cmd in [
        "bash -c 'env'",
        "echo \"$(env)\"",
        "bash -c $'\\x65nv'",
        "bash -c 'e''nv'",
    ] {
        let (message, detail) = denied(cmd, &dir.path());
        assert_eq!(detail, json!({"verb": "env", "shape": "nested"}), "{cmd}");
        assert!(
            message.starts_with(
                "[KL-ENV] `env` inside this command prints every environment variable's value"
            ),
            "{message}"
        );
    }
    assert_eq!(kl_env("X=\"$(env | grep A)\"", &dir.path()), None);
    // A nested dump that redirects is no dump this layer refuses.
    assert_eq!(kl_env("bash -c 'env > x'", &dir.path()), None);
    // One that redirects only its errors still prints, and is no bare dump.
    assert_eq!(kl_env("bash -c 'env 2>/dev/null'", &dir.path()), None);
}

#[test]
fn a_dump_in_a_script_the_call_runs_is_refused_where_it_prints() {
    let dir = Scratch::new();
    dir.file("run.sh", "env\n");
    for cmd in ["bash run.sh", "keyless run -s A -- bash run.sh"] {
        let (message, detail) = denied(cmd, &dir.path());
        assert_eq!(detail, json!({"verb": "env", "shape": "script"}), "{cmd}");
        let expected = format!(
            "[KL-ENV] `env` in the script {}/run.sh, which this call runs, prints",
            dir.path()
        );
        assert!(message.starts_with(&expected), "{message}");
    }
    // A sealed run prints nothing.
    assert_eq!(
        kl_env("keyless run --sealed -- bash run.sh", &dir.path()),
        None
    );
    dir.file("run.sh", "E=$(env)\n");
    assert_eq!(kl_env("bash run.sh", &dir.path()), None);
    dir.file("run.sh", "python3 -c 'import os; print(os.environ)'\n");
    let (message, detail) = denied("bash run.sh", &dir.path());
    assert_eq!(detail, json!({"verb": "python3", "expr": "os.environ"}));
    let expected = format!(
        "[KL-ENV] `python3` in the script {}/run.sh, which this call runs, is being asked",
        dir.path()
    );
    assert!(message.starts_with(&expected), "{message}");
}
