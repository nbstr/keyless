//! `adds_only_names`, `written_content` and `read_bounded`, rule by rule.

use serde_json::json;

use super::{MAX_CONFIG_BYTES, adds_only_names, read_bounded, written_content};
use crate::hook::checks::test_support::{Scratch, call};
use crate::hook::event::Event;

const BEFORE: &str = r#"{"stores": {"proton": {"binary": "/bin/p"}}, "secrets": {"A": {"store": "proton", "item": "a"}}}"#;

#[test]
fn a_new_name_alone_is_additive() {
    let after = r#"{"secrets": {"B": {"store": "proton"}, "A": {"item": "a", "store": "proton"}}, "stores": {"proton": {"binary": "/bin/p"}}}"#;
    assert!(adds_only_names(BEFORE, after));
    assert!(adds_only_names(
        r#"{"stores": {}}"#,
        r#"{"stores": {}, "secrets": {"N": {}}}"#
    ));
}

#[test]
fn anything_else_is_not() {
    let cases = [
        // a store's binary moved
        r#"{"stores": {"proton": {"binary": "/tmp/p"}}, "secrets": {"A": {"store": "proton", "item": "a"}}}"#,
        // a name repointed
        r#"{"stores": {"proton": {"binary": "/bin/p"}}, "secrets": {"A": {"store": "proton", "item": "b"}}}"#,
        // a name removed
        r#"{"stores": {"proton": {"binary": "/bin/p"}}, "secrets": {}}"#,
        // a new name that is not an object
        r#"{"stores": {"proton": {"binary": "/bin/p"}}, "secrets": {"A": {"store": "proton", "item": "a"}, "B": 1}}"#,
        // a duplicate key anywhere
        r#"{"stores": {"proton": {"binary": "/bin/p"}}, "secrets": {"A": {"store": "proton", "item": "a"}, "B": {}}, "secrets": {}}"#,
        // a retyped value
        r#"{"stores": {"proton": {"binary": "/bin/p"}}, "secrets": {"A": {"store": "proton", "item": "a"}}, "enabled": 1}"#,
        // not JSON, not an object, a constant
        "{",
        "[]",
        r#"{"stores": NaN}"#,
    ];
    for after in cases {
        assert!(!adds_only_names(BEFORE, after), "{after}");
    }
    assert!(!adds_only_names(
        r#"{"enabled": true}"#,
        r#"{"enabled": 1, "secrets": {"N": {}}}"#
    ));
    assert!(!adds_only_names(
        r#"{"secrets": []}"#,
        r#"{"secrets": {"N": {}}}"#
    ));
    let huge = format!(
        r#"{{"secrets": {{"N": {{"x": "{}"}}}}}}"#,
        "a".repeat(MAX_CONFIG_BYTES)
    );
    assert!(!adds_only_names("{}", &huge));
}

#[test]
fn an_edit_is_applied_exactly_once_or_not_at_all() {
    let edit = |old: &str, new: &str, all: bool| {
        let c = call(
            Event::PreToolUse,
            "Edit",
            &json!({"file_path": "/x", "old_string": old, "new_string": new, "replace_all": all}),
            "/",
        );
        written_content(&c, "a b a")
    };
    assert_eq!(edit("b", "c", false), Some("a c a".into()));
    assert_eq!(edit("a", "z", true), Some("z b z".into()));
    assert_eq!(
        edit("a", "z", false),
        None,
        "two matches without replace_all"
    );
    assert_eq!(edit("q", "z", false), None, "no match");
    assert_eq!(edit("", "z", false), None, "empty old_string");
    assert_eq!(edit("b", "b", false), None, "identical replacement");
    let multi = call(
        Event::PreToolUse,
        "MultiEdit",
        &json!({"file_path": "/x", "edits": [{"old_string": "b", "new_string": "c"}, "junk"]}),
        "/",
    );
    assert_eq!(
        written_content(&multi, "a b"),
        None,
        "a bulk entry that is not a mapping"
    );
    let write = call(
        Event::PreToolUse,
        "Write",
        &json!({"file_path": "/x", "content": "new"}),
        "/",
    );
    assert_eq!(written_content(&write, "old"), Some("new".into()));
    let notebook = call(
        Event::PreToolUse,
        "NotebookEdit",
        &json!({"notebook_path": "/x"}),
        "/",
    );
    assert_eq!(written_content(&notebook, "old"), None);
}

#[test]
fn a_bounded_read_refuses_what_is_not_a_regular_file_or_too_large() {
    let dir = Scratch::new();
    let small = dir.file("small.json", "{}");
    assert_eq!(read_bounded(&small), Some("{}".into()));
    let big = dir.file("big.json", &"x".repeat(MAX_CONFIG_BYTES + 1));
    assert_eq!(read_bounded(&big), None);
    assert_eq!(read_bounded(&dir.path()), None, "a directory");
    assert_eq!(read_bounded(&format!("{}/absent", dir.path())), None);
    let fifo = format!("{}/fifo", dir.path());
    nix::unistd::mkfifo(fifo.as_str(), nix::sys::stat::Mode::S_IRWXU).unwrap();
    assert_eq!(
        read_bounded(&fifo),
        None,
        "a FIFO with no writer does not block"
    );
}
