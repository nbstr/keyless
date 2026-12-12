//! The Claude Code wire format, both directions.

use serde_json::{Map, Value, json};

use super::{ClaudeCode, kind_of};
use crate::hook::adapter::Adapter;
use crate::hook::call::ToolKind;
use crate::hook::event::Event;
use crate::hook::verdict::Verdict;

fn parse(event: Event, payload: &Value) -> Option<crate::hook::call::Call> {
    ClaudeCode.parse(event, payload.to_string().as_bytes())
}

fn render(payload: &Value, verdict: &Verdict) -> Option<Value> {
    let event = match payload["hook_event_name"].as_str() {
        Some("PostToolUse") => Event::PostToolUse,
        _ => Event::PreToolUse,
    };
    let call = parse(event, payload).unwrap();
    ClaudeCode
        .render(&call, verdict)
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn a_payload_becomes_a_call_with_every_field_typed() {
    let call = parse(
        Event::PreToolUse,
        &json!({
            "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": "/w",
            "session_id": "s", "permission_mode": "default",
            "tool_input": {"command": "ls", "content": 3, "notebook_path": "/n", "path": "/p"}
        }),
    )
    .unwrap();
    assert_eq!(call.kind, ToolKind::Shell);
    assert_eq!(call.tool, "Bash");
    assert_eq!(call.command, "ls");
    assert_eq!(call.content, "", "a non-string field is the empty string");
    assert_eq!(call.file_path, "/n", "notebook_path wins over path");
    assert_eq!((call.cwd.as_str(), call.session_id.as_str()), ("/w", "s"));
    assert_eq!(call.permission_mode, "default");
    assert_eq!(call.response, Value::Null);
}

#[test]
fn an_empty_file_path_falls_through_to_the_next_key() {
    let call = parse(
        Event::PreToolUse,
        &json!({"hook_event_name": "PreToolUse", "tool_input": {"file_path": "", "path": "/p"}}),
    )
    .unwrap();
    assert_eq!(call.file_path, "/p");
}

#[test]
fn what_is_not_a_payload_for_this_event_is_no_opinion() {
    for raw in [
        "",
        "   ",
        "[]",
        "\"x\"",
        "{",
        "null",
        "{\"tool_name\":\"Bash\"}",
    ] {
        assert!(
            ClaudeCode
                .parse(Event::PreToolUse, raw.as_bytes())
                .is_none(),
            "{raw}"
        );
    }
    assert!(ClaudeCode.parse(Event::PreToolUse, b"\xff\xfe").is_none());
    let post = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash"});
    assert!(parse(Event::PreToolUse, &post).is_none());
    assert!(parse(Event::PostToolUse, &post).is_some());
}

#[test]
fn a_wrongly_typed_tool_input_is_an_empty_one() {
    let call = parse(
        Event::PreToolUse,
        &json!({"hook_event_name": "PreToolUse", "tool_name": 4, "tool_input": ["/etc/passwd"]}),
    )
    .unwrap();
    assert!(call.input.is_empty());
    assert_eq!((call.tool.as_str(), call.kind), ("", ToolKind::Other));
}

#[test]
fn the_tool_kinds_are_claude_codes_tools() {
    assert_eq!(kind_of("Bash"), ToolKind::Shell);
    for t in ["Read", "NotebookRead"] {
        assert_eq!(kind_of(t), ToolKind::FileRead);
    }
    for t in ["Grep", "Glob"] {
        assert_eq!(kind_of(t), ToolKind::Search);
    }
    for t in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
        assert_eq!(kind_of(t), ToolKind::FileWrite);
    }
    for t in ["WebFetch", "bash", ""] {
        assert_eq!(kind_of(t), ToolKind::Other);
    }
}

#[test]
fn a_pre_tool_use_deny_is_a_permission_decision() {
    let out = render(
        &json!({"hook_event_name": "PreToolUse"}),
        &Verdict::Deny {
            reason: "no".into(),
        },
    );
    assert_eq!(
        out,
        Some(json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "no"}}))
    );
}

#[test]
fn a_post_tool_use_deny_is_a_block() {
    let out = render(
        &json!({"hook_event_name": "PostToolUse"}),
        &Verdict::Deny {
            reason: "no".into(),
        },
    );
    assert_eq!(out, Some(json!({"decision": "block", "reason": "no"})));
}

#[test]
fn a_rewrite_is_the_whole_input_with_its_fields_replaced_and_no_decision() {
    let mut updated = Map::new();
    updated.insert("file_path".into(), json!("/view"));
    let out = render(
        &json!({"hook_event_name": "PreToolUse",
                "tool_input": {"file_path": "/.env", "limit": 5}}),
        &Verdict::Proceed {
            updated,
            context: vec!["a".into(), "b".into()],
        },
    )
    .unwrap();
    assert_eq!(
        out,
        json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": {"file_path": "/view", "limit": 5},
            "additionalContext": "a\n\nb"}})
    );
}

#[test]
fn advice_alone_carries_no_input_and_silence_writes_nothing() {
    let call = json!({"hook_event_name": "PreToolUse", "tool_input": {"command": "x"}});
    let out = render(
        &call,
        &Verdict::Proceed {
            updated: Map::new(),
            context: vec!["a".into()],
        },
    );
    assert_eq!(
        out,
        Some(
            json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "a"}})
        )
    );
    assert_eq!(render(&call, &Verdict::silent()), None);
}

#[test]
fn no_rendering_says_allow() {
    let call = json!({"hook_event_name": "PreToolUse", "tool_input": {}});
    let mut updated = Map::new();
    updated.insert("x".into(), json!(1));
    for verdict in [
        Verdict::Deny { reason: "r".into() },
        Verdict::Proceed {
            updated,
            context: vec!["c".into()],
        },
    ] {
        let text = render(&call, &verdict).unwrap().to_string();
        assert!(!text.contains("allow"), "{text}");
    }
}
