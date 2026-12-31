//! KL-ENV inside an interpreter: a dump is denied, a copy is not. Expected
//! answers are Python's `env_dump.run` and `_dump_position` on the same text.

use serde_json::{Value, json};

use super::{dump_position, interpreter_dump};
use crate::hook::config::Config;
use crate::hook::verdict::Opinion;

fn verdict(cmd: &str) -> Option<Value> {
    verdict_with(cmd, &Config::default())
}

fn verdict_with(cmd: &str, cfg: &Config) -> Option<Value> {
    match interpreter_dump(cmd, cfg, None) {
        Some(Opinion::Deny { detail, .. }) => Some(Value::Object(detail)),
        None => None,
        other => panic!("{cmd:?}: expected a deny or nothing, got {other:?}"),
    }
}

#[test]
fn an_expression_inside_a_sink_is_denied() {
    assert_eq!(
        verdict("python3 -c \"import os; print(os.environ)\""),
        Some(json!({"verb": "python3", "expr": "os.environ"}))
    );
    assert_eq!(
        verdict("php -r 'var_dump($_ENV);'"),
        Some(json!({"verb": "php", "expr": "$_ENV"}))
    );
}

#[test]
fn a_sink_open_before_a_binding_wins_over_the_binding() {
    // `{ env: process.env }` alone would read as a copy bound to a key.
    assert_eq!(
        dump_position("console.log({ env: process.env })", "node").as_deref(),
        Some("process.env")
    );
}

#[test]
fn a_copy_handed_to_a_child_is_not_a_dump() {
    assert_eq!(
        verdict("python3 -c \"import os; e = dict(os.environ); subprocess.run(c, env=e)\""),
        None
    );
    assert_eq!(
        verdict("node -e \"spawn(c, { env: { ...process.env } })\""),
        None
    );
    assert_eq!(verdict("node -e \"console.log(process.env.HOME)\""), None);
}

#[test]
fn a_copy_that_reaches_a_sink_later_is_denied_one_hop_on() {
    assert_eq!(
        verdict("python3 -c \"import os; e = dict(os.environ); print(e)\""),
        Some(json!({"verb": "python3", "expr": "dict(os.environ), held in e"}))
    );
    assert_eq!(
        dump_position("e = os.environ\nprint(e)", "python3").as_deref(),
        Some("os.environ, held in e")
    );
}

#[test]
fn the_hop_is_one_and_only_forward() {
    assert_eq!(
        dump_position("e = os.environ; f = e; print(f)", "python3"),
        None
    );
    assert_eq!(dump_position("print(e); e = os.environ", "python3"), None);
    assert_eq!(dump_position("e = os.environ; print(ee)", "python3"), None);
}

#[test]
fn an_expression_that_is_neither_sunk_nor_bound_is_denied() {
    assert_eq!(
        dump_position("f(os.environ)", "python3").as_deref(),
        Some("os.environ")
    );
}

#[test]
fn language_sinks_follow_the_interpreter() {
    assert_eq!(
        verdict("ruby -e \"env = ENV.to_h; p env\""),
        Some(json!({"verb": "ruby", "expr": "ENV.to_h, held in env"}))
    );
    assert_eq!(
        verdict("python3 -c \"import os; e = dict(os.environ); p = subprocess.run(c, env=e)\""),
        None
    );
    assert_eq!(
        verdict("perl -e 'my %e = %ENV; say %e'"),
        Some(json!({"verb": "perl", "expr": "%ENV, held in e"}))
    );
}

#[test]
fn only_an_interpreter_head_is_read() {
    assert_eq!(verdict("echo os.environ"), None);
}

#[test]
fn a_nested_payload_is_read_through_the_configured_interpreters() {
    let cmd = "bash -c 'python3 -c \"import os; print(os.environ)\"'";
    assert_eq!(
        verdict(cmd),
        Some(json!({"verb": "python3", "expr": "os.environ"}))
    );
    let mut cfg = Config::default();
    cfg.interpreters
        .retain(|name| name.as_str() != Some("bash"));
    assert_eq!(verdict_with(cmd, &cfg), None);
}

#[test]
fn the_message_names_the_binary_and_the_expression() {
    let Some(Opinion::Deny { message, .. }) = interpreter_dump(
        "python3 -c 'import os; print(os.environ)'",
        &Config::default(),
        None,
    ) else {
        panic!("no deny");
    };
    assert!(
        message.starts_with(
            "[KL-ENV] `python3` is being asked to print the whole environment object \
             (`os.environ`), which serialises every value including credentials. Refused."
        ),
        "{message}"
    );
    assert!(message.contains("`{ ...process.env }`"), "{message}");
}

// Python's `_interpreter_dump` reads every text `command_texts` finds, so an
// interpreter inside a substitution is read (#193, nbstr/keyless#82).
#[test]
fn an_interpreter_inside_a_substitution_is_read() {
    assert_eq!(
        verdict("echo \"$(python3 -c 'import os; print(os.environ)')\""),
        Some(json!({"verb": "python3", "expr": "os.environ"}))
    );
}
