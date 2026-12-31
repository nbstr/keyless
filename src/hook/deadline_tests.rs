//! The deadline's arithmetic, its refusal and its gate, in process. The watchdog
//! itself ends the process it runs in, so `tests/hook_deadline.rs` drives it.

use std::ffi::OsString;

use serde_json::{Value, json};

use super::super::adapter::for_agent;
use super::super::event::Event;
use super::super::parse_args;
use super::{
    CHECK, DEFAULT_REGISTERED_MS, FLAG, Gate, MESSAGE, SETUP_REGISTERED_MS, deadline_ms, refusal,
    registered_ms,
};

fn call(event: Event) -> super::super::call::Call {
    let name = event.name();
    let stdin = json!({"hook_event_name": name, "tool_name": "Bash",
                       "tool_input": {"command": "x"}, "cwd": "/w", "session_id": "s"})
    .to_string();
    for_agent("claude-code")
        .unwrap()
        .parse(event, stdin.as_bytes())
        .unwrap()
}

#[test]
fn a_registered_limit_is_read_in_seconds_and_anything_else_is_the_old_ten() {
    assert_eq!(registered_ms(Some("60")), 60_000);
    assert_eq!(registered_ms(Some("0.5")), 500);
    assert_eq!(registered_ms(Some("10")), 10_000);
    assert_eq!(registered_ms(Some("0.001")), 1);
    assert_eq!(registered_ms(Some("86400")), 86_400_000);
    for wrong in [
        None,
        Some(""),
        Some("0"),
        Some("0.0001"),
        Some("-5"),
        Some("1e3"),
        Some("inf"),
        Some("nan"),
        Some(" 60"),
        Some("6_0"),
        Some("60."),
        Some(".5"),
        Some("60s"),
        Some("86400.001"),
        Some("99999999999999999999"),
    ] {
        assert_eq!(registered_ms(wrong), DEFAULT_REGISTERED_MS, "{wrong:?}");
    }
}

#[test]
fn the_deadline_is_four_fifths_of_the_limit() {
    assert_eq!(deadline_ms(10_000), 8_000);
    assert_eq!(deadline_ms(60_000), 48_000);
    assert_eq!(deadline_ms(1), 0);
    assert_eq!(deadline_ms(u64::MAX), u64::MAX / 5);
}

#[test]
fn the_command_line_carries_the_limit_in_either_spelling_and_without_it_is_ten() {
    let words = |w: &[&str]| w.iter().map(OsString::from).collect::<Vec<_>>();
    let base = ["pre-tool-use", "--agent", "claude-code"];
    assert_eq!(parse_args(&words(&base)).unwrap().registered_ms, 10_000);
    for extra in [
        &["--registered-timeout", "60"][..],
        &["--registered-timeout=60"][..],
        &["--registered-timeout", "5", "--registered-timeout", "60"][..],
    ] {
        let mut all = base.to_vec();
        all.extend_from_slice(extra);
        assert_eq!(
            parse_args(&words(&all)).unwrap().registered_ms,
            60_000,
            "{extra:?}"
        );
    }
    // A value it cannot read keeps the guard and the old limit; it is never a
    // reason to give no opinion.
    let mut all = base.to_vec();
    all.extend_from_slice(&["--registered-timeout", "soon"]);
    assert_eq!(parse_args(&words(&all)).unwrap().registered_ms, 10_000);
    let mut all = base.to_vec();
    all.push("--registered-timeout");
    assert_eq!(parse_args(&words(&all)).unwrap().registered_ms, 10_000);
}

#[test]
fn the_refusal_is_a_deny_before_the_tool_runs_and_a_block_after_it() {
    let adapter = for_agent("claude-code").unwrap();
    let pre = refusal(adapter, &call(Event::PreToolUse), false, 8_000).unwrap();
    let pre_out: Value = serde_json::from_slice(&pre.bytes).unwrap();
    assert_eq!(
        pre_out,
        json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
               "permissionDecision": "deny", "permissionDecisionReason": MESSAGE}})
    );
    assert_eq!(
        (pre.row.check.as_str(), pre.row.verdict, pre.row.mode),
        (CHECK, "deny", "enforce")
    );
    assert_eq!(
        pre.row.detail,
        Some(json!({"deadline_ms": 8000}).as_object().unwrap().clone())
    );

    let post = refusal(adapter, &call(Event::PostToolUse), false, 8_000).unwrap();
    let post_out: Value = serde_json::from_slice(&post.bytes).unwrap();
    assert_eq!(post_out, json!({"decision": "block", "reason": MESSAGE}));
}

#[test]
fn in_observe_mode_the_refusal_is_recorded_and_added_as_context() {
    let adapter = for_agent("claude-code").unwrap();
    let seen = refusal(adapter, &call(Event::PreToolUse), true, 8_000).unwrap();
    let out: Value = serde_json::from_slice(&seen.bytes).unwrap();
    assert_eq!(
        out,
        json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
               "additionalContext": format!("[observe] {CHECK} would block this call.\n\n{MESSAGE}")}})
    );
    assert_eq!(seen.row.mode, "observe");
}

#[test]
fn the_message_tells_the_session_to_split_and_names_no_way_out() {
    assert!(MESSAGE.starts_with("Too long to judge"));
    assert!(MESSAGE.contains("Split"));
    for word in ["DISABLE", "disable", "observe", "hooks.json"] {
        assert!(!MESSAGE.contains(word), "{word}");
    }
}

#[test]
fn the_gate_is_claimed_once() {
    let gate = Gate::default();
    let other = gate.clone();
    assert!(gate.claim());
    assert!(!other.claim());
    assert!(!gate.claim());
}

#[test]
fn the_fragment_setup_installs_registers_the_limit_doctor_expects() {
    let fragment: Value =
        serde_json::from_str(include_str!("../../hooks/settings-fragment.json")).unwrap();
    for event in ["PreToolUse", "PostToolUse"] {
        let handler = &fragment["hooks"][event][0]["hooks"][0];
        let timeout = handler["timeout"].as_u64().unwrap();
        assert_eq!(timeout * 1000, SETUP_REGISTERED_MS, "{event}");
        let command = handler["command"].as_str().unwrap();
        assert!(
            command.ends_with(&format!(" {FLAG} {timeout}")),
            "{event}: {command}"
        );
    }
}
