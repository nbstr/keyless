//! Comparison, the row and the shadow log, in process.

use serde_json::json;

use super::compare::{Answer, Exit, Side, check_ids, facets};
use super::row::{About, row};
use super::shadowlog::ShadowLog;
use super::tests::scratch;

fn side(exit: Exit, stdout: &str) -> Side {
    Side {
        exit,
        stdout: stdout.as_bytes().to_vec(),
        elapsed_ms: 1,
    }
}

#[test]
fn answers_agree_on_json_value_and_not_on_whitespace() {
    let py = side(
        Exit::Ok,
        r#"{"decision": "block", "reason": "KL-FILE: no"}"#,
    );
    let rs = side(Exit::Ok, r#"{"reason":"KL-FILE: no","decision":"block"}"#);
    assert!(facets(&py, &rs, false).is_empty());
    assert!(facets(&side(Exit::Ok, "\n"), &side(Exit::Ok, ""), false).is_empty());

    let other = side(Exit::Ok, r#"{"decision":"block","reason":"KL-FILE: No"}"#);
    assert_eq!(facets(&py, &other, false), ["stdout"]);
    assert_eq!(facets(&py, &side(Exit::Ok, ""), false), ["stdout"]);
    assert_eq!(
        facets(&side(Exit::Failed, ""), &side(Exit::Ok, ""), false),
        ["exit"]
    );
    assert_eq!(facets(&py, &rs, true), ["views"]);
}

#[test]
fn a_decision_is_read_off_the_answers_shape() {
    for (text, decision) in [
        ("", "none"),
        ("not json", "unparsed"),
        (r#"{"decision":"block","reason":"r"}"#, "deny"),
        (
            r#"{"hookSpecificOutput":{"permissionDecision":"deny"}}"#,
            "deny",
        ),
        (
            r#"{"hookSpecificOutput":{"updatedInput":{},"additionalContext":"c"}}"#,
            "rewrite",
        ),
        (
            r#"{"hookSpecificOutput":{"additionalContext":"c"}}"#,
            "warn",
        ),
        (r#"{"x":1}"#, "other"),
    ] {
        assert_eq!(Answer::of(text.as_bytes()).decision(), decision, "{text}");
    }
}

#[test]
fn check_ids_are_every_kl_id_named_once_and_nothing_else() {
    assert_eq!(
        check_ids(b"[observe] KL-DEADLINE would block. KL-FILE- and KL-FILE, KL-, kl-x, KL-ENV2"),
        ["KL-DEADLINE", "KL-ENV2", "KL-FILE"]
    );
    assert!(check_ids(b"").is_empty());
}

/// A stand-in for a value the payload and an answer carry. Not
/// credential-shaped, so nothing refuses writing it here.
const CANARY: &str = "canary-value-7f3a9c";

#[test]
fn a_row_carries_the_shape_and_digests_and_never_a_value() {
    let stdin = json!({
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": format!("echo {CANARY}"), "timeout": 5},
        "cwd": "/w", "session_id": "s"
    })
    .to_string();
    let py = side(
        Exit::Ok,
        &json!({"decision": "block", "reason": format!("KL-LITERAL {CANARY}")}).to_string(),
    );
    let rs = side(Exit::Ok, "");
    let line = row(
        &About::of("PreToolUse", stdin.as_bytes()),
        stdin.as_bytes(),
        &py,
        &rs,
        &["stdout"],
    );
    let text = String::from_utf8(line.clone()).unwrap();
    assert!(text.ends_with('\n') && text.matches('\n').count() == 1);
    assert!(!text.contains(CANARY) && !text.contains("canary"), "{text}");
    let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(value["event"], "PreToolUse");
    assert_eq!(value["tool"], "Bash");
    assert_eq!(value["facets"], json!(["stdout"]));
    assert_eq!(value["python"]["decision"], "deny");
    assert_eq!(value["python"]["checks"], json!(["KL-LITERAL"]));
    assert_eq!(value["python"]["digest"].as_str().unwrap().len(), 16);
    assert_eq!(value["rust"]["decision"], "none");
    assert_eq!(
        value["payload"]["input"],
        json!([{"key": "command", "type": "string", "len": 5 + CANARY.len()},
               {"key": "timeout", "type": "number", "len": 0}])
    );
}

#[test]
fn a_row_stays_under_pipe_buf_whatever_the_payload_and_answers_hold() {
    // Control characters escape to six bytes each: the widest a key, a tool
    // name, a session and a working directory can be made.
    let wide = |n: usize| "\u{1}".repeat(n);
    let input: serde_json::Map<String, serde_json::Value> = (0..40)
        .map(|i| (format!("{}{i:02}", wide(60)), json!("v")))
        .collect();
    let stdin = json!({
        "tool_name": wide(100), "session_id": wide(100), "cwd": wide(400),
        "tool_input": input,
    })
    .to_string();
    let about = About::of("PreToolUse", stdin.as_bytes());
    let ids: String = (0..300)
        .map(|i| format!("KL-{i:04}{} ", "A".repeat(60)))
        .collect();
    let small = row(
        &about,
        b"{}",
        &side(Exit::Ok, ""),
        &side(Exit::Failed, ""),
        &["exit"],
    );
    let small: serde_json::Value = serde_json::from_slice(&small).unwrap();
    assert!(
        small.get("truncated").is_none(),
        "the control: a small row is whole"
    );

    let line = row(
        &about,
        stdin.as_bytes(),
        &side(Exit::Ok, &ids),
        &side(Exit::Failed, &ids),
        &["exit"],
    );
    assert!(
        line.len() <= crate::hook::decisions::PIPE_BUF,
        "{}",
        line.len()
    );
    let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(value["truncated"], true);
    assert_eq!(value["payload"]["input"], json!([]));

    let checks = check_ids(ids.as_bytes());
    assert_eq!(checks.len(), super::compare::IDS_MAX);
    assert!(checks.iter().all(|id| id.len() <= super::compare::ID_MAX));
}

#[test]
fn the_log_rotates_at_its_cap_and_the_counters_survive_rotation() {
    let dir = scratch("rotate");
    let log = ShadowLog::new(dir.clone(), 100);
    let row = |n: u8| {
        let mut line = vec![b'a' + n; 39];
        line.push(b'\n');
        line
    };
    log.record("PreToolUse", Some(&row(0)));
    log.record("PreToolUse", Some(&row(1)));
    assert!(!log.rotated_path().exists(), "80 bytes is under the cap");
    log.record("PreToolUse", Some(&row(2)));
    assert_eq!(
        std::fs::read(log.rotated_path()).unwrap(),
        [row(0), row(1)].concat()
    );
    assert_eq!(std::fs::read(log.log_path()).unwrap(), row(2));
    log.record("PostToolUse", None);
    log.record("PreToolUse", None);
    for n in 3..5 {
        log.record("PreToolUse", Some(&row(n)));
    }
    // A second rotation replaces the first: two files at most.
    assert_eq!(
        std::fs::read(log.rotated_path()).unwrap(),
        [row(2), row(3)].concat()
    );
    assert_eq!(std::fs::read(log.log_path()).unwrap(), row(4));

    let counts = log.counts().unwrap();
    assert_eq!(counts.calls_on("PreToolUse"), 6);
    assert_eq!(counts.disagreements_on("PreToolUse"), 5);
    assert_eq!(counts.calls_on("PostToolUse"), 1);
    assert_eq!(counts.disagreements_on("PostToolUse"), 0);
    assert!(!counts.since.is_empty() && counts.since <= counts.last);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "hook-shadow-counts.json",
            "hook-shadow.jsonl",
            "hook-shadow.jsonl.1",
            "hook-shadow.lock"
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_agreement_counts_the_call_and_writes_no_row() {
    let dir = scratch("agree");
    let log = ShadowLog::new(dir.clone(), 1000);
    log.record("PreToolUse", None);
    assert!(!log.log_path().exists());
    assert_eq!(log.counts().unwrap().calls_on("PreToolUse"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_view_differs_when_the_python_file_is_absent_or_other_bytes() {
    let dir = scratch("views");
    let path = dir.join("v.env");
    let views = vec![(path.to_string_lossy().into_owned(), b"names".to_vec())];
    assert!(super::shadow::views_differ(&views));
    std::fs::write(&path, "names").unwrap();
    assert!(!super::shadow::views_differ(&views));
    std::fs::write(&path, "other").unwrap();
    assert!(super::shadow::views_differ(&views));
    assert!(!super::shadow::views_differ(&[]));
    let _ = std::fs::remove_dir_all(&dir);
}
