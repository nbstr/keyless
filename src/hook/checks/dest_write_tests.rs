//! KL-DEST's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case; these name each rule so a mutant that
//! breaks one fails here first.

use serde_json::{Value, json};

use super::run;
use crate::hook::checks::test_support::{PROSE, Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn write(event: Event, tool: &str, input: &Value, cwd: &str) -> Option<Opinion> {
    run(&call(event, tool, input, cwd), &Config::default()).unwrap()
}

#[test]
fn a_write_tool_over_an_existing_protected_file_is_refused() {
    let dir = Scratch::new();
    let path = dir.file(".env", PROSE);
    for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
        let input = json!({"file_path": ".env", "content": "HOST=x\n"});
        let (message, detail) = denied(write(Event::PreToolUse, tool, &input, &dir.path()));
        assert!(
            message.starts_with(&format!(
                "[KL-DEST] {path} matched the protected pattern `.env`. Its content is a \
                 credential, so this {tool} is refused.\n\n"
            )),
            "{message}"
        );
        assert_eq!(detail["tool"], tool);
        assert_eq!(detail["path"], path.as_str());
        assert_eq!(detail["resolved"], true);
        assert_eq!(detail["names"], 0);
    }
}

#[test]
fn creating_a_protected_file_is_left_to_kl_write() {
    let dir = Scratch::new();
    let input = json!({"file_path": ".env", "content": "HOST=x\n"});
    assert_eq!(write(Event::PreToolUse, "Write", &input, &dir.path()), None);
}

#[test]
fn an_unprotected_destination_a_read_tool_and_a_post_call_have_no_opinion() {
    let dir = Scratch::new();
    dir.file("main.rs", PROSE);
    dir.file(".env", PROSE);
    let cwd = dir.path();
    let unprotected = json!({"file_path": "main.rs", "content": "x"});
    assert_eq!(write(Event::PreToolUse, "Write", &unprotected, &cwd), None);
    let env = json!({"file_path": ".env", "content": "x"});
    assert_eq!(write(Event::PreToolUse, "Read", &env, &cwd), None);
    assert_eq!(write(Event::PostToolUse, "Write", &env, &cwd), None);
    assert_eq!(
        write(Event::PreToolUse, "Write", &json!({"content": "x"}), &cwd),
        None
    );
}

#[test]
fn a_protected_destination_that_cannot_be_resolved_is_refused() {
    let input = json!({"file_path": "~nobody/.env", "content": "x"});
    let (message, detail) = denied(write(Event::PreToolUse, "Write", &input, "/"));
    assert!(message.contains("Names could not be read from it (unresolvable path)."));
    assert_eq!(detail["resolved"], false);
    assert_eq!(detail["path"], "~nobody/.env");
}

#[test]
fn an_allowed_path_is_exempt() {
    let dir = Scratch::new();
    dir.file(".env.example", PROSE);
    let input = json!({"file_path": ".env.example", "content": "x"});
    assert_eq!(write(Event::PreToolUse, "Edit", &input, &dir.path()), None);
}

#[test]
fn the_refusal_names_the_copy_and_the_in_place_route_byte_for_byte() {
    let dir = Scratch::new();
    let path = dir.file(".env", PROSE);
    let input = json!({"file_path": path, "old_string": "a", "new_string": "b"});
    let (message, _) = denied(write(Event::PreToolUse, "Edit", &input, &dir.path()));
    assert_eq!(
        message,
        format!(
            "[KL-DEST] {path} matched the protected pattern `.env`. Its content is a \
             credential, so this Edit is refused.\n\nThe refusal is about the COPY, not about \
             the edit. Before a write tool applies, the host writes the destination's current \
             on-disk content, verbatim and unredacted, to\n    ~/.claude/file-history/<session \
             id>/<sha256 of the path>@v<N>\nThat copy outlives the file, it is never redacted, \
             and a resumed session duplicates it into a new directory. One edit copies the \
             whole file.\n\nNames could not be read from it (not key/value shaped).\n\nWhat \
             still works:\n  * Change a value that is NOT itself a secret, in place, from the \
             shell — an in-place shell edit is not copied:\n        sed -i '' \
             's|^SOME_HOST=.*|SOME_HOST=new.example|' {path}\n  * Use a value without reading \
             it — what keyless will do for each name above:\n        keyless run -s <NAME> -- \
             <the command that needs it>\n\nIf this path holds no real secret — a fixture, a \
             template, an example — add it to `allowed_add` in ~/.config/keyless/hooks.json, \
             or in `.keyless-hooks.json` in the project (the bare `allowed` key REPLACES the \
             defaults rather than extending them), and this refusal stops for it. The person running this session can disable the whole \
             pack for a session with KEYLESS_HOOKS_DISABLE=1 in the settings file's `env` \
             block. A session cannot set its own environment, which is the point. Re-issuing \
             this write in another spelling will not produce a different answer."
        )
    );
}

#[test]
fn the_detail_clips_the_path_in_characters_as_python_slices() {
    let dir = Scratch::new();
    let deep = format!("{}/{}", dir.path(), "é".repeat(100));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(format!("{deep}/.env"), PROSE).unwrap();
    let input = json!({"file_path": format!("{deep}/.env"), "content": "x"});
    let (_, detail) = denied(write(Event::PreToolUse, "Write", &input, &dir.path()));
    assert_eq!(detail["path"].as_str().unwrap().chars().count(), 160);
}
