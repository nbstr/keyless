//! The merge over each shape a Python registration of the pack has been
//! written in: each is replaced in place by the pointer, and the removal takes
//! back the pointer that replaced it and nothing else.

use std::path::{Path, PathBuf};

use crate::cmd::receipt::ClaudeRecord;

use super::super::forwarder::Forwarder;
use super::super::json::{parse, render};
use super::super::unmerge::unmerge;
use super::merge;
use super::tests::{BIN, DEFAULTS, GUIDE, POST, PRE, events, h, handlers, no_forwarder, run};

/// The shapes a Python registration has been written in, each with the
/// timeout and flag the pointer that replaces it must carry.
const PYTHON_SHAPES: [(&str, Option<u64>, &str); 7] = [
    // A warm launcher chosen at run time, the default timeout, no flag.
    (
        "w=\"${CLAUDE_CONFIG_DIR:-$HOME/.claude}/tools/warmhook/bin/warmhook\"; [ -x \"$w\" ] || w=python3; exec \"$w\" \"${HOME}/projects/keyless/hooks/keyless_hook.py\"",
        Some(10),
        "60",
    ),
    // `hooks/install.py` before the limit moved.
    ("python3 /src/keyless/hooks/keyless_hook.py", Some(10), "60"),
    // `hooks/install.py` after it.
    (
        "python3 /src/keyless/hooks/keyless_hook.py --registered-timeout 60",
        Some(60),
        "60",
    ),
    // `$HOME` in the path, and no timeout at all.
    ("python3 \"${HOME}/k/hooks/keyless_hook.py\"", None, "60"),
    // A wrapper program whose argv names the script.
    (
        "/usr/local/bin/warmhook python3 /src/keyless/hooks/keyless_hook.py",
        Some(10),
        "60",
    ),
    // A shell program choosing its interpreter at run time.
    (
        "w=/x; [ -x \"$w\" ] || w=python3; exec \"$w\" /k/keyless_hook.py",
        Some(10),
        "60",
    ),
    // A longer limit somebody chose is kept, and the flag follows it.
    (
        "python3 /k/keyless_hook.py --registered-timeout 120",
        Some(120),
        "120",
    ),
];

#[test]
fn every_python_shape_is_replaced_in_place_by_the_pointer() {
    for (command, timeout, flag) in PYTHON_SHAPES {
        let timeout_field = timeout.map_or_else(String::new, |t| format!(", \"timeout\": {t}"));
        let text = format!(
            r#"{{"model": "x", "hooks": {{"PreToolUse": [{{"matcher": "", "hooks": [
                {{"type": "command", "command": {}{timeout_field}}}
            ]}}]}}, "z": 1}}"#,
            serde_json::to_string(command).expect("quote")
        );
        let merged = run(&text, &ClaudeRecord::default(), DEFAULTS);
        let wanted =
            format!("{BIN} hook pre-tool-use --agent claude-code --registered-timeout {flag}");
        let pre: Vec<_> = handlers(&merged.doc)
            .into_iter()
            .filter(|(event, _, _)| event == "PreToolUse")
            .collect();
        let seconds: f64 = flag.parse().expect("number");
        assert_eq!(pre, [h("PreToolUse", &wanted, seconds)], "{command}");
        // In place: the group's matcher is still there, and so is every key
        // around the hooks, in its order.
        let out = render(&merged.doc).expect("renders");
        assert!(out.contains("\"matcher\": \"\""), "{command}: {out}");
        assert!(
            out.starts_with("{\n  \"model\": \"x\",\n  \"hooks\""),
            "{command}: {out}"
        );
        let (model, hooks, z) = (
            out.find("\"model\"").expect("model"),
            out.find("\"hooks\"").expect("hooks"),
            out.find("\"z\": 1").expect("z"),
        );
        assert!(model < hooks && hooks < z, "{command}: {out}");
        assert!(!out.contains("keyless_hook.py"), "{command}: {out}");
        assert!(events(&merged.record).contains(&"PreToolUse"), "{command}");
        assert!(
            merged
                .changes
                .iter()
                .any(|line| line.contains("replaced the PreToolUse entry")),
            "{command}: {:?}",
            merged.changes
        );
    }
}

#[test]
fn a_python_entry_the_receipt_already_records_is_migrated_too() {
    // An install by `hooks/install.py` recorded both events. The receipt's
    // record does not stop the migration: the script it names is going.
    let record = ClaudeRecord {
        events: vec!["PreToolUse".into(), "PostToolUse".into()],
        ..ClaudeRecord::default()
    };
    let text = r#"{"hooks": {
        "PreToolUse": [{"hooks": [{"type": "command", "command": "python3 /k/hooks/keyless_hook.py --registered-timeout 60", "timeout": 60}]}],
        "PostToolUse": [{"hooks": [{"type": "command", "command": "python3 /k/hooks/keyless_hook.py --registered-timeout 60", "timeout": 60}]}]
    }}"#;
    let merged = run(text, &record, DEFAULTS);
    assert_eq!(
        handlers(&merged.doc),
        [
            h("PreToolUse", PRE, 60.0),
            h("PostToolUse", POST, 60.0),
            h("SessionStart", GUIDE, 10.0)
        ]
    );
    let again = merge(
        &merged.doc,
        Path::new(BIN),
        &merged.record,
        DEFAULTS,
        &no_forwarder,
    )
    .expect("merges");
    assert!(again.changes.is_empty(), "{:?}", again.changes);
}

#[test]
fn a_second_python_entry_on_the_event_is_removed_and_its_neighbours_stay() {
    let text = r#"{"hooks": {"PreToolUse": [
        {"hooks": [{"type": "command", "command": "python3 /a/keyless_hook.py"}, {"type": "command", "command": "/theirs/guard"}]},
        {"hooks": [{"type": "command", "command": "python3 /b/keyless_hook.py"}]}
    ]}}"#;
    let merged = run(text, &ClaudeRecord::default(), DEFAULTS);
    let pre: Vec<_> = handlers(&merged.doc)
        .into_iter()
        .filter(|(event, _, _)| event == "PreToolUse")
        .map(|(_, command, _)| command)
        .collect();
    assert_eq!(pre, [PRE, "/theirs/guard"]);
}

#[test]
fn a_python_entry_beside_a_pointer_is_removed_and_the_event_is_not_claimed() {
    // The pointer was there first, so it is whoever wrote it's; the Python
    // entry beside it is the one that blocks every call once its script goes.
    let text = format!(
        r#"{{"hooks": {{"PreToolUse": [
            {{"hooks": [{{"type": "command", "command": "{PRE}", "timeout": 60}}]}},
            {{"hooks": [{{"type": "command", "command": "python3 /a/keyless_hook.py"}}]}}
        ]}}}}"#
    );
    let merged = run(&text, &ClaudeRecord::default(), DEFAULTS);
    let pre: Vec<_> = handlers(&merged.doc)
        .into_iter()
        .filter(|(event, _, _)| event == "PreToolUse")
        .collect();
    assert_eq!(pre, [h("PreToolUse", PRE, 60.0)]);
    assert!(!events(&merged.record).contains(&"PreToolUse"));
}

#[test]
fn a_forwarder_script_is_named_and_never_edited() {
    let text = r#"{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "bash /theirs/pre.sh", "timeout": 30}]}]}}"#;
    let forwarded = |command: &str| {
        command.contains("/theirs/pre.sh").then(|| Forwarder {
            file: PathBuf::from("/theirs/pre.sh"),
            line: 4,
        })
    };
    let merged = merge(
        &parse(text).expect("parses"),
        Path::new(BIN),
        &ClaudeRecord::default(),
        DEFAULTS,
        &forwarded,
    )
    .expect("merges");
    let pre: Vec<_> = handlers(&merged.doc)
        .into_iter()
        .filter(|(event, _, _)| event == "PreToolUse")
        .collect();
    assert_eq!(pre, [h("PreToolUse", "bash /theirs/pre.sh", 30.0)]);
    assert!(!events(&merged.record).contains(&"PreToolUse"));
    let said = merged.notes.join("\n");
    assert!(said.contains("/theirs/pre.sh, line 4"), "{said}");
    assert!(said.contains(PRE), "{said}");
}

#[test]
fn unmerge_removes_a_migrated_entry_and_never_a_forwarder_or_a_foreign_handler() {
    let text = r#"{"hooks": {"PreToolUse": [{"matcher": "", "hooks": [
        {"type": "command", "command": "python3 /k/keyless_hook.py"},
        {"type": "command", "command": "bash /theirs/pre.sh"}
    ]}]}}"#;
    let merged = run(text, &ClaudeRecord::default(), DEFAULTS);
    let (back, _) = unmerge(&merged.doc, &merged.record);
    assert_eq!(
        handlers(&back),
        [(
            "PreToolUse".to_owned(),
            "bash /theirs/pre.sh".to_owned(),
            None
        )]
    );
}

#[test]
fn a_forwarder_beside_a_python_entry_is_named_after_the_entry_is_replaced() {
    let text = r#"{"hooks": {"PostToolUse": [
        {"hooks": [{"type": "command", "command": "python3 /k/keyless_hook.py", "timeout": 60}]},
        {"hooks": [{"type": "command", "command": "bash /theirs/followup.sh"}]}
    ]}}"#;
    let forwarded = |command: &str| {
        command.contains("/theirs/followup.sh").then(|| Forwarder {
            file: PathBuf::from("/theirs/followup.sh"),
            line: 3,
        })
    };
    let merged = merge(
        &parse(text).expect("parses"),
        Path::new(BIN),
        &ClaudeRecord::default(),
        DEFAULTS,
        &forwarded,
    )
    .expect("merges");
    let post: Vec<_> = handlers(&merged.doc)
        .into_iter()
        .filter(|(event, _, _)| event == "PostToolUse")
        .map(|(_, command, _)| command)
        .collect();
    assert_eq!(post, [POST, "bash /theirs/followup.sh"]);
    let said = merged.notes.join("\n");
    assert!(
        said.contains(
            "PostToolUse also reaches the Python pack through /theirs/followup.sh, line 3"
        ),
        "{said}"
    );
}
