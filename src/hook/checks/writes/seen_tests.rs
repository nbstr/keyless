//! KL-SEEN's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case; these name each rule so a mutant that
//! breaks one fails here first. Decoys are assembled at run time.

use serde_json::{Value, json};

use super::{flatten, run};
use crate::hook::checks::test_support::call;
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn vendor() -> String {
    format!("{}{}", "gh", "p_") + &"a1B2c3D4e5F6".repeat(3)
}

fn after(response: Value) -> Option<Opinion> {
    let mut c = call(Event::PostToolUse, "Bash", &json!({"command": "x"}), "/");
    c.response = response;
    run(&c, &Config::default()).unwrap()
}

fn note(opinion: Option<Opinion>) -> (String, serde_json::Map<String, Value>) {
    match opinion {
        Some(Opinion::Warn { message, detail }) => (message, detail),
        other => panic!("expected a warn, got {other:?}"),
    }
}

#[test]
fn proven_output_is_reported_as_in_the_transcript() {
    let (message, detail) = note(after(json!({"stdout": format!("key {}\n", vendor())})));
    assert!(message.starts_with(
        "[KL-SEEN] The output just returned contains 1 credential-shaped value(s) (github_pat)."
    ));
    assert!(!message.contains(&vendor()));
    assert_eq!(detail["shapes"], json!(["github_pat"]));
}

#[test]
fn name_keyed_output_gets_the_softer_note() {
    let line = format!("API_{}=a1B2c3D4e5F6g7H8", "TOKEN");
    let (message, _) = note(after(Value::String(line)));
    assert!(
        message.starts_with(
            "[KL-SEEN] 1 value(s) in the output just returned sit behind a field NAME"
        )
    );
}

#[test]
fn output_is_read_whatever_shape_it_arrived_in() {
    assert_eq!(flatten(&json!("a")), "a");
    assert_eq!(flatten(&json!(["a", 1, "b"])), "a\n\nb");
    assert_eq!(
        flatten(&json!({"text": "t", "stdout": "o", "stderr": "", "result": 3, "content": ["c"]})),
        "o\nc\nt"
    );
    assert_eq!(flatten(&json!(7)), "");
    let long = "x".repeat(200_001);
    assert_eq!(flatten(&json!(long)).len(), 200_000);
}

#[test]
fn nothing_shaped_or_a_pre_call_is_silent() {
    assert!(after(json!({"stdout": "all good"})).is_none());
    assert!(after(Value::Null).is_none());
    let pre = call(
        Event::PreToolUse,
        "Bash",
        &json!({"command": vendor()}),
        "/",
    );
    assert!(run(&pre, &Config::default()).unwrap().is_none());
}
