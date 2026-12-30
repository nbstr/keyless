//! The command line and the whole decision, in process.

use std::ffi::OsString;
use std::path::PathBuf;

use serde_json::{Map, Value, json};

use super::call::Call;
use super::config::Config;
use super::env::Env;
use super::event::Event;
use super::pyos::Raised;
use super::registry::{Check, Tier};
use super::verdict::Opinion;
use super::{parse_args, respond};

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn the_command_line_takes_an_event_and_an_agent_in_either_order() {
    for words in [
        &["pre-tool-use", "--agent", "claude-code"][..],
        &["--agent", "claude-code", "pre-tool-use"][..],
        &["pre-tool-use", "--agent=claude-code"][..],
    ] {
        let request = parse_args(&args(words)).unwrap();
        assert_eq!(request.event, Event::PreToolUse);
        assert_eq!(request.adapter.name(), "claude-code");
    }
    let request = parse_args(&args(&["post-tool-use", "--agent", "claude-code"])).unwrap();
    assert_eq!(request.event, Event::PostToolUse);
}

#[test]
fn a_command_line_it_cannot_use_is_one_line_naming_why() {
    let cases: [(&[&str], &str); 6] = [
        (&[], "no event given"),
        (&["--agent", "claude-code"], "no event given"),
        (
            &["PreToolUse", "--agent", "claude-code"],
            "`PreToolUse` is not an event",
        ),
        (&["pre-tool-use"], "--agent is required"),
        (
            &["pre-tool-use", "--agent", "codex"],
            "no adapter for the agent `codex`",
        ),
        (
            &["pre-tool-use", "--agent", "claude-code", "extra"],
            "`extra` is not an argument",
        ),
    ];
    for (words, expected) in cases {
        let reason = parse_args(&args(words)).unwrap_err();
        assert!(reason.contains(expected), "{words:?}: {reason}");
        assert!(!reason.contains('\n'));
    }
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("keyless-hook-respond-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        Fixture { root }
    }
    fn env(&self, extra: &[(&str, &str)]) -> Env {
        let root = self.root.clone();
        let extra: Vec<(String, String)> = extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Env::from_lookup(move |name| match name {
            "HOME" => Some(root.join("home").into_os_string()),
            "KEYLESS_HOOKS_STATE" => Some(root.join("state").into_os_string()),
            _ => extra
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| OsString::from(v)),
        })
    }
    fn rows(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.join("state").join("hook-decisions.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
    fn hooks_json(&self, body: &str) {
        let dir = self.root.join("home").join(".config").join("keyless");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hooks.json"), body).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn deny(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(Some(Opinion::Deny {
        message: "no".into(),
        detail: Map::new(),
    }))
}

const CHECK: &str = "KL-T";

const DENY: [Check; 1] = [Check {
    id: CHECK,
    event: Event::PreToolUse,
    tier: Tier::Block,
    run: deny,
}];

fn payload() -> Vec<u8> {
    json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "x"}})
        .to_string()
        .into_bytes()
}

fn request() -> super::Request {
    parse_args(&args(&["pre-tool-use", "--agent", "claude-code"])).unwrap()
}

#[test]
fn a_deny_is_rendered_and_recorded() {
    let f = Fixture::new("deny");
    let out = respond(request(), &payload(), &f.env(&[]), &DENY).unwrap();
    let out: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
    let rows = f.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0]["check"].clone(), rows[0]["mode"].clone()),
        (json!("KL-T"), json!("enforce"))
    );
}

#[test]
fn the_disable_variable_and_the_enabled_key_each_turn_the_engine_off() {
    let f = Fixture::new("off");
    assert_eq!(
        respond(
            request(),
            &payload(),
            &f.env(&[("KEYLESS_HOOKS_DISABLE", "1")]),
            &DENY
        ),
        None
    );
    f.hooks_json(r#"{"enabled": false}"#);
    assert_eq!(respond(request(), &payload(), &f.env(&[]), &DENY), None);
    assert!(f.rows().is_empty());
}

#[test]
fn the_observe_variable_and_the_observe_key_each_record_instead_of_acting() {
    let f = Fixture::new("observe");
    for (extra, body) in [
        (&[("KEYLESS_HOOKS_OBSERVE", "1")][..], "{}"),
        (&[][..], r#"{"observe": true}"#),
    ] {
        f.hooks_json(body);
        let out = respond(request(), &payload(), &f.env(extra), &DENY).unwrap();
        let out: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            out,
            json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                   "additionalContext": "[observe] KL-T would block this call.\n\nno"}})
        );
    }
    let modes: Vec<Value> = f.rows().iter().map(|r| r["mode"].clone()).collect();
    assert_eq!(modes, vec![json!("observe"), json!("observe")]);
}

#[test]
fn a_config_that_does_not_parse_leaves_the_engine_on() {
    let f = Fixture::new("broken");
    f.hooks_json(r#"{"enabled": false"#);
    assert!(respond(request(), &payload(), &f.env(&[]), &DENY).is_some());
}

#[test]
fn a_payload_for_the_other_event_gets_no_opinion() {
    let f = Fixture::new("event");
    let post = parse_args(&args(&["post-tool-use", "--agent", "claude-code"])).unwrap();
    assert_eq!(respond(post, &payload(), &f.env(&[]), &DENY), None);
    assert!(f.rows().is_empty());
}
