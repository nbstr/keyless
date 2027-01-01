//! KL-FILE's rules on the file tools, and its messages, by name.
//! `tests/hook_parity.rs` holds the port to the Python check on every corpus
//! case; these name each rule so a mutant that breaks one fails here first.
//! The shell half is in `file_read_bash_tests.rs`.

use serde_json::{Value, json};

use super::message::{deny_text, statement_sentence};
use super::run;
use crate::hook::checks::test_support::{PROSE, Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::Host;
use crate::hook::verdict::Opinion;

fn judge(event: Event, tool: &str, input: &Value, cwd: &str) -> Option<Opinion> {
    run(&call(event, tool, input, cwd), &Config::default()).unwrap()
}

// ── dispatch ────────────────────────────────────────────────────────────────

#[test]
fn only_a_pre_tool_use_call_is_judged() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    let input = json!({"command": "cat .env"});
    assert!(judge(Event::PreToolUse, "Bash", &input, &dir.path()).is_some());
    assert_eq!(judge(Event::PostToolUse, "Bash", &input, &dir.path()), None);
}

#[test]
fn a_glob_search_is_not_a_grep() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    let input = json!({"path": ".env", "pattern": "*"});
    assert!(judge(Event::PreToolUse, "Grep", &input, &dir.path()).is_some());
    assert_eq!(judge(Event::PreToolUse, "Glob", &input, &dir.path()), None);
}

// ── Read ────────────────────────────────────────────────────────────────────

#[test]
fn a_protected_read_is_rewritten_to_a_names_only_view_holding_no_value() {
    let dir = Scratch::new();
    let path = dir.file(".env", PROSE);
    let input = json!({"file_path": ".env", "limit": 5});
    let Some(Opinion::Rewrite { message, fields }) =
        judge(Event::PreToolUse, "Read", &input, &dir.path())
    else {
        panic!("expected a rewrite");
    };
    let view = fields["file_path"].as_str().unwrap().to_owned();
    assert_eq!(fields.len(), 1, "a rewrite patches file_path alone");
    assert!(view.ends_with(".env") && view.contains("/keyless-hook-views/"));
    assert_eq!(
        message,
        format!(
            "[KL-FILE] {path} matched the protected pattern `.env`, so this Read was redirected \
             to a names-only view at {view}. The 0 name(s) it declares are listed there, each \
             with what keyless will actually do for it; no value is, and the plaintext is not \
             obtainable in this session."
        )
    );
    let text = std::fs::read_to_string(&view).unwrap();
    let _ = std::fs::remove_file(&view);
    assert_eq!(
        text,
        format!(
            "# keyless: {path} holds credentials.\n# This is a NAMES-ONLY view. No value from \
             that file appears below,\n# and no value from it is available to this session.\n#\n\
             # no names could be read from this file (not key/value shaped).\n# its content is \
             withheld in full.\n"
        )
    );
    assert!(!text.contains("prose"), "content reached the view");
}

#[test]
fn the_view_is_named_by_the_digest_of_the_resolved_path() {
    let dir = Scratch::new();
    let path = dir.file(".env", PROSE);
    let input = json!({"file_path": path});
    let Some(Opinion::Rewrite { fields, .. }) =
        judge(Event::PreToolUse, "Read", &input, &dir.path())
    else {
        panic!("expected a rewrite");
    };
    let view = fields["file_path"].as_str().unwrap();
    let _ = std::fs::remove_file(view);
    let digest: String = crate::audit::sha256::digest(path.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        view.ends_with(&format!("/keyless-hook-views/{}.env", &digest[..16])),
        "{view}"
    );
}

#[test]
fn a_read_of_an_absent_or_unprotected_file_has_no_opinion() {
    let dir = Scratch::new();
    dir.file("notes.txt", PROSE);
    for path in [".env", "notes.txt", ""] {
        let input = json!({"file_path": path});
        assert_eq!(
            judge(Event::PreToolUse, "Read", &input, &dir.path()),
            None,
            "{path}"
        );
    }
}

#[test]
fn a_protected_read_that_cannot_be_resolved_is_refused_not_let_through() {
    let input = json!({"file_path": "~nobody/.env"});
    let (message, detail) = denied(judge(Event::PreToolUse, "Read", &input, "/"));
    assert!(
        message.starts_with(
            "[KL-FILE] ~nobody/.env matched the protected pattern `.env`. Its content is a \
             credential, so this Read is refused.\n\n"
        ),
        "{message}"
    );
    assert!(message.contains("(none readable: unresolvable path)"));
    assert_eq!(detail["path"], "~nobody/.env");
    assert_eq!(detail["names"], 0);
}

#[test]
fn a_notebook_read_is_judged_as_a_read() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    let input = json!({"notebook_path": ".env"});
    assert!(matches!(
        judge(Event::PreToolUse, "NotebookRead", &input, &dir.path()),
        Some(Opinion::Rewrite { .. })
    ));
}

// ── Grep ────────────────────────────────────────────────────────────────────

#[test]
fn a_grep_of_a_protected_file_is_refused_and_of_a_directory_is_not() {
    let dir = Scratch::new();
    let path = dir.file(".env", PROSE);
    let grep = |p: &str| {
        judge(
            Event::PreToolUse,
            "Grep",
            &json!({"path": p, "pattern": "X"}),
            &dir.path(),
        )
    };
    let (message, detail) = denied(grep(".env"));
    assert!(
        message.starts_with(&format!(
            "[KL-FILE] {path} matched the protected pattern `.env`. Its content is a \
             credential, so this Grep is refused.\n\nHow that match was reached: `.env` \
             matched `.env` literally, as written.\n\n"
        )),
        "{message}"
    );
    assert_eq!(detail["path"], path.as_str());
    assert_eq!(detail["names"], 0);
    assert_eq!(detail["origin"], "literal");
    assert_eq!(grep(&dir.path()), None);
    assert_eq!(grep(""), None);
    // A DIRECTORY whose name is protected is not a protected file.
    std::fs::create_dir(dir.0.join("sub")).unwrap();
    std::fs::create_dir(dir.0.join("sub/.env")).unwrap();
    assert_eq!(grep("sub/.env"), None);
}

#[test]
fn a_grep_path_that_is_not_a_string_has_no_opinion() {
    let input = json!({"path": [".env"]});
    assert_eq!(judge(Event::PreToolUse, "Grep", &input, "/"), None);
}

// ── messages ────────────────────────────────────────────────────────────────

#[test]
fn the_refusal_without_names_is_byte_for_byte_pythons() {
    let text = deny_text(".env", ".env", &[], "", "Grep", None, &Host::from_process()).unwrap();
    assert_eq!(
        text,
        "[KL-FILE] .env matched the protected pattern `.env`. Its content is a credential, so \
         this Grep is refused.\n\nThe names it declares — no values: (none readable: \
         unknown)\n\nWhat keyless will do for each name above:\n    keyless run -s <NAME> -- \
         <the command you were going to run>\nThere is no verb that prints a value, so \
         re-issuing this read in another spelling will not produce one.\n\nThe person running \
         this session can exempt a path by adding it to `allowed_add` in \
         ~/.config/keyless/hooks.json, or in `.keyless-hooks.json` in the project (the bare \
         `allowed` key REPLACES the defaults rather than extending them), or disable this pack for a session by setting \
         KEYLESS_HOOKS_DISABLE=1 in the settings file's `env` block. A session cannot set its \
         own environment, which is the point."
    );
}

#[test]
fn the_statement_sentence_names_a_head_spelled_like_a_regex() {
    let cfg = Config::default();
    assert_eq!(
        statement_sentence("V", "", &cfg),
        "The operand was read out of V, in a statement with no recognised head."
    );
    assert_eq!(
        statement_sentence("V", "cat", &cfg),
        "The operand was read out of V, as an argument of `cat`."
    );
    assert_eq!(
        statement_sentence("V", "(if|x)", &cfg),
        "The operand was read out of V, in a statement whose head `(if|x)` carries a regex \
         or glob metacharacter rather than being spelled like a command name."
    );
    // `[` is a real command, on `non_readers`, and is never called a regex.
    assert_eq!(
        statement_sentence("V", "[", &cfg),
        "The operand was read out of V, as an argument of `[`."
    );
}
