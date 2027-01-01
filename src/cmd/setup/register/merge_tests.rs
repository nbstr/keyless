//! The merge over each shape an existing settings file can hold, and the
//! removal that has to take back exactly what the merge recorded.

use std::path::Path;

use crate::cmd::receipt::ClaudeRecord;

use super::super::forwarder::Forwarder;
use super::super::json::{Json, parse, render};
use super::super::unmerge::unmerge;
use super::{ALLOW, DENY, Merged, Options, merge};

pub(super) const BIN: &str = "/opt/homebrew/bin/keyless";
pub(super) const PRE: &str =
    "/opt/homebrew/bin/keyless hook pre-tool-use --agent claude-code --registered-timeout 60";
pub(super) const POST: &str =
    "/opt/homebrew/bin/keyless hook post-tool-use --agent claude-code --registered-timeout 60";
pub(super) const GUIDE: &str =
    "/opt/homebrew/bin/keyless guide --session-start --agent claude-code";

pub(super) const DEFAULTS: Options = Options {
    restore: false,
    with_guide: true,
};

pub(super) fn no_forwarder(_: &str) -> Option<Forwarder> {
    None
}

pub(super) fn run(text: &str, record: &ClaudeRecord, options: Options) -> Merged {
    merge(
        &parse(text).expect("fixture parses"),
        Path::new(BIN),
        record,
        options,
        &no_forwarder,
    )
    .expect("merges")
}

/// Every `(event, command, timeout)` registered, in file order.
pub(super) fn handlers(doc: &Json) -> Vec<(String, String, Option<f64>)> {
    let mut out = Vec::new();
    if let Some(Json::Object(events)) = doc.get("hooks") {
        for (event, groups) in events {
            let Json::Array(groups) = groups else {
                continue;
            };
            for group in groups {
                let Some(Json::Array(list)) = group.get("hooks") else {
                    continue;
                };
                for handler in list {
                    out.push((
                        event.clone(),
                        handler
                            .get("command")
                            .and_then(Json::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        handler.get("timeout").and_then(Json::as_seconds),
                    ));
                }
            }
        }
    }
    out
}

pub(super) fn h(event: &str, command: &str, timeout: f64) -> (String, String, Option<f64>) {
    (event.to_owned(), command.to_owned(), Some(timeout))
}

pub(super) fn events(record: &ClaudeRecord) -> Vec<&str> {
    record.events.iter().map(String::as_str).collect()
}

#[test]
fn an_empty_file_gets_three_pointers_and_the_rules_and_records_all_of_it() {
    let merged = run("{}", &ClaudeRecord::default(), DEFAULTS);
    assert_eq!(
        handlers(&merged.doc),
        [
            h("PreToolUse", PRE, 60.0),
            h("PostToolUse", POST, 60.0),
            h("SessionStart", GUIDE, 10.0)
        ]
    );
    assert_eq!(
        events(&merged.record),
        ["PreToolUse", "PostToolUse", "SessionStart"]
    );
    assert_eq!(merged.record.allow, ALLOW);
    assert_eq!(merged.record.deny, DENY);
    // Exactly the handler ADR 0006 names: no matcher, the status message.
    let text = render(&merged.doc).expect("renders");
    assert!(!text.contains("matcher"), "{text}");
    assert!(text.contains("\"statusMessage\": \"keyless\""), "{text}");
    assert!(!text.contains("python3"), "{text}");
}

#[test]
fn no_guide_leaves_session_start_out() {
    let merged = run(
        "{}",
        &ClaudeRecord::default(),
        Options {
            restore: false,
            with_guide: false,
        },
    );
    assert!(
        handlers(&merged.doc)
            .iter()
            .all(|(event, _, _)| event != "SessionStart")
    );
    assert_eq!(events(&merged.record), ["PreToolUse", "PostToolUse"]);
}

#[test]
fn a_second_merge_over_the_first_has_nothing_to_do() {
    let first = run("{}", &ClaudeRecord::default(), DEFAULTS);
    let again = merge(
        &first.doc,
        Path::new(BIN),
        &first.record,
        DEFAULTS,
        &no_forwarder,
    )
    .expect("merges");
    assert!(again.changes.is_empty(), "{:?}", again.changes);
    assert_eq!(
        handlers(&again.doc),
        [
            h("PreToolUse", PRE, 60.0),
            h("PostToolUse", POST, 60.0),
            h("SessionStart", GUIDE, 10.0)
        ]
    );
    assert_eq!(
        events(&again.record),
        ["PreToolUse", "PostToolUse", "SessionStart"]
    );
}

#[test]
fn a_pointer_somebody_removed_stays_removed_until_restore() {
    let first = run("{}", &ClaudeRecord::default(), DEFAULTS);
    let mut doc = first.doc.clone();
    doc.get_mut("hooks").expect("hooks").remove("PostToolUse");
    let again =
        merge(&doc, Path::new(BIN), &first.record, DEFAULTS, &no_forwarder).expect("merges");
    assert!(again.changes.is_empty(), "{:?}", again.changes);
    assert!(
        again
            .notes
            .iter()
            .any(|note| note.contains("PostToolUse handler you removed"))
    );
    let restored = merge(
        &doc,
        Path::new(BIN),
        &first.record,
        Options {
            restore: true,
            with_guide: true,
        },
        &no_forwarder,
    )
    .expect("merges");
    assert!(
        handlers(&restored.doc)
            .iter()
            .any(|(_, command, _)| command == POST)
    );
}

#[test]
fn an_older_pointer_is_moved_to_setups_limit_and_a_longer_one_is_kept() {
    // A binary that exists under another path than the one setup runs as:
    // the pointer keeps naming it, and only its limit moves.
    let dir = std::env::temp_dir().join(format!("keyless-merge-older-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let theirs = dir.join("keyless");
    std::fs::write(&theirs, "").expect("write");
    let bin = Path::new(BIN);
    let word = theirs.display().to_string();
    let text = format!(
        r#"{{"hooks": {{
            "PreToolUse": [{{"hooks": [{{"type": "command", "command": "{word} hook pre-tool-use --agent claude-code", "timeout": 10}}]}}],
            "PostToolUse": [{{"hooks": [{{"type": "command", "command": "{word} hook post-tool-use --agent claude-code --registered-timeout 60", "timeout": 120}}]}}]
        }}}}"#
    );
    let merged = merge(
        &parse(&text).expect("parses"),
        bin,
        &ClaudeRecord::default(),
        DEFAULTS,
        &no_forwarder,
    )
    .expect("merges");
    let _ = std::fs::remove_dir_all(&dir);
    let found = handlers(&merged.doc);
    assert_eq!(
        found[0],
        h(
            "PreToolUse",
            &format!("{word} hook pre-tool-use --agent claude-code --registered-timeout 60"),
            60.0
        )
    );
    assert_eq!(
        found[1],
        h(
            "PostToolUse",
            &format!("{word} hook post-tool-use --agent claude-code --registered-timeout 120"),
            120.0
        )
    );
}

#[test]
fn a_pointer_naming_a_binary_that_is_gone_is_pointed_at_this_one() {
    let text = r#"{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "/gone/keyless hook pre-tool-use --agent claude-code --registered-timeout 60", "timeout": 60}]}]}}"#;
    let merged = run(text, &ClaudeRecord::default(), DEFAULTS);
    assert_eq!(handlers(&merged.doc)[0], h("PreToolUse", PRE, 60.0));
}

#[test]
fn a_rule_the_person_wrote_first_is_not_recorded_as_setups() {
    let text = r#"{"permissions": {"allow": ["Bash(keyless items:*)"]}}"#;
    let merged = run(text, &ClaudeRecord::default(), DEFAULTS);
    assert!(
        !merged
            .record
            .allow
            .iter()
            .any(|rule| rule == "Bash(keyless items:*)")
    );
    assert_eq!(
        merged.record.allow,
        [
            "Bash(keyless fields:*)",
            "Bash(keyless doctor:*)",
            "Bash(keyless --version)"
        ]
    );
}

#[test]
fn unmerge_takes_back_exactly_the_merge_and_leaves_the_rest_byte_for_byte() {
    let text = r#"{
  "model": "x",
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/theirs/stop"
          }
        ]
      }
    ]
  },
  "permissions": {
    "allow": [
      "Bash(keyless items:*)"
    ]
  }
}
"#;
    let merged = run(text, &ClaudeRecord::default(), DEFAULTS);
    let (back, changes) = unmerge(&merged.doc, &merged.record);
    assert!(!changes.is_empty());
    assert_eq!(render(&back).expect("renders"), text);
}

#[test]
fn a_shape_that_cannot_be_merged_into_is_refused() {
    for text in [
        r#"{"hooks": []}"#,
        r#"{"hooks": {"PreToolUse": {}}}"#,
        r#"{"permissions": []}"#,
    ] {
        assert!(
            merge(
                &parse(text).expect("parses"),
                Path::new(BIN),
                &ClaudeRecord::default(),
                DEFAULTS,
                &no_forwarder
            )
            .is_err(),
            "{text}"
        );
    }
}
