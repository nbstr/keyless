//! KL-WRITE's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case; these name each rule so a mutant that
//! breaks one fails here first. Decoys are assembled at run time.

use serde_json::{Value, json};

use super::run;
use crate::hook::checks::test_support::{call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn vendor() -> String {
    format!("{}{}", "gh", "p_") + &"a1B2c3D4e5F6".repeat(3)
}

fn named_line() -> String {
    format!("API_{}=a1B2c3D4e5F6g7H8", "TOKEN")
}

fn write(tool: &str, input: &Value) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, tool, input, "/"),
        &Config::default(),
    )
    .unwrap()
}

fn warned(opinion: Option<Opinion>) -> (String, serde_json::Map<String, Value>) {
    match opinion {
        Some(Opinion::Warn { message, detail }) => (message, detail),
        other => panic!("expected a warn, got {other:?}"),
    }
}

#[test]
fn a_vendor_literal_where_the_reader_expands_is_substituted() {
    let input = json!({"file_path": "/p/.env", "content": format!("GH_TOKEN={}\n", vendor())});
    let Some(Opinion::Rewrite { message, fields }) = write("Write", &input) else {
        panic!("expected a rewrite");
    };
    assert_eq!(
        fields,
        json!({"content": "GH_TOKEN=${GH_TOKEN}\n"})
            .as_object()
            .unwrap()
            .clone()
    );
    assert!(message.starts_with(
        "[KL-WRITE] This write was CHANGED before it reached disk: 1 credential-shaped literal(s)"
    ));
    assert!(message.contains("  at        content line 1\n"));
    assert!(!message.contains(&vendor()));
}

#[test]
fn a_vendor_literal_where_the_reader_does_not_expand_is_refused() {
    let input =
        json!({"file_path": "/p/app.ts", "content": format!("const k = \"{}\";\n", vendor())});
    let (message, detail) = denied(write("Write", &input));
    assert!(message.starts_with(
        "[KL-WRITE] 1 credential-shaped literal(s) are being written into /p/app.ts, and that"
    ));
    assert_eq!(detail["reader"], "opaque");
    assert_eq!(detail["shapes"], json!(["github_pat"]));
    assert_eq!(detail["fields"], json!(["content"]));
}

#[test]
fn an_allowed_path_downgrades_the_refusal_to_a_note() {
    let input = json!({"file_path": "/p/notes.md.ts", "content": vendor()});
    assert!(matches!(write("Write", &input), Some(Opinion::Deny { .. })));
    let input = json!({"file_path": "/p/api.pub", "content": vendor()});
    let (message, detail) = warned(write("Write", &input));
    assert!(message.contains("matches `*.pub` in the `allowed` list"));
    assert_eq!(detail["allowed_by"], "*.pub");
}

#[test]
fn a_name_keyed_match_is_reported_and_never_edited_in_any_file() {
    for path in ["/p/run.sh", "/p/app.ts"] {
        let input = json!({"file_path": path, "content": named_line()});
        let (message, detail) = warned(write("Write", &input));
        assert!(message.contains("The write proceeded UNCHANGED"));
        assert!(message.contains("  at        content line 1\n"));
        assert_eq!(detail["shapes"], json!(["named_credential"]));
    }
}

#[test]
fn a_rewrite_reports_the_name_keyed_matches_it_left() {
    let content = format!("A={}\n{}\n", vendor(), named_line());
    let input = json!({"file_path": "/p/.env", "content": content});
    let Some(Opinion::Rewrite { message, fields }) = write("Write", &input) else {
        panic!("expected a rewrite");
    };
    assert_eq!(fields["content"], format!("A=${{A}}\n{}\n", named_line()));
    assert!(message.contains("Also reported and NOT changed: 1 value(s)"));
    assert!(message.contains("at content line 2."));
}

#[test]
fn old_string_is_neither_rewritten_nor_judged() {
    let input = json!({"file_path": "/p/.env", "old_string": vendor(), "new_string": "X=1"});
    assert!(write("Edit", &input).is_none());
}

#[test]
fn a_bulk_edit_is_rewritten_in_its_own_entry() {
    let input = json!({"file_path": "/p/.env", "edits": [
        {"old_string": "a", "new_string": format!("K={}", vendor())},
        {"old_string": "b", "new_string": "plain"},
    ]});
    let Some(Opinion::Rewrite { fields, .. }) = write("MultiEdit", &input) else {
        panic!("expected a rewrite");
    };
    assert_eq!(fields["edits"][0]["new_string"], "K=${K}");
    assert_eq!(fields["edits"][1]["new_string"], "plain");
}

#[test]
fn a_read_or_a_post_call_is_silent() {
    let input = json!({"file_path": "/p/.env", "content": vendor()});
    assert!(write("Read", &input).is_none());
    let post = call(Event::PostToolUse, "Write", &input, "/");
    assert!(run(&post, &Config::default()).unwrap().is_none());
}
