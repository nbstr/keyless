//! The decision rows of `super`: their shape, their caps, and the file.

use std::os::unix::fs::PermissionsExt;

use serde_json::{Map, Value, json};

use super::{LogFile, Mode, PIPE_BUF, Row, Sink, ascii_escaped};
use crate::hook::call::{Call, ToolKind};
use crate::hook::event::Event;

fn call(tool: &str, session: &str, cwd: &str) -> Call {
    Call {
        event: Event::PreToolUse,
        tool: tool.into(),
        kind: ToolKind::Other,
        input: Map::new(),
        command: String::new(),
        file_path: String::new(),
        content: String::new(),
        cwd: cwd.into(),
        session_id: session.into(),
        permission_mode: String::new(),
        response: Value::Null,
    }
}

fn without_ts(line: &[u8]) -> (String, String) {
    let text = String::from_utf8(line.to_vec()).unwrap();
    let ts_end = text.find("\",\"check\"").unwrap();
    (text[7..ts_end].to_owned(), text[ts_end..].to_owned())
}

#[test]
fn a_row_is_the_python_rows_fields_in_its_order() {
    let mut detail = Map::new();
    detail.insert("fields".into(), json!(["content"]));
    let row = Row::about(
        "KL-X",
        "rewrite",
        Mode::Observe,
        &call("Write", "s1", "/w"),
        Some(detail),
    );
    let (ts, rest) = without_ts(&row.line());
    assert_eq!(ts.len(), 20, "{ts}");
    assert!(ts.ends_with('Z') && ts.as_bytes()[10] == b'T', "{ts}");
    assert_eq!(
        rest,
        "\",\"check\":\"KL-X\",\"verdict\":\"rewrite\",\"mode\":\"observe\",\"tool\":\"Write\",\
         \"session\":\"s1\",\"cwd\":\"/w\",\"detail\":{\"fields\":[\"content\"]}}\n"
    );
}

#[test]
fn an_empty_detail_is_no_detail() {
    let row = Row::about(
        "KL-X",
        "warn",
        Mode::Enforce,
        &call("Bash", "", ""),
        Some(Map::new()),
    );
    let (_, rest) = without_ts(&row.line());
    assert!(rest.ends_with("\"cwd\":\"\"}\n"), "{rest}");
}

#[test]
fn the_payload_fields_are_capped_in_characters_not_bytes() {
    let row = Row::about(
        "KL-X",
        "deny",
        Mode::Enforce,
        &call(&"é".repeat(50), &"s".repeat(70), &"c".repeat(250)),
        None,
    );
    assert_eq!(row.tool.chars().count(), 40);
    assert_eq!(row.session.len(), 64);
    assert_eq!(row.cwd.len(), 200);
}

#[test]
fn an_error_row_carries_nothing_from_the_call() {
    let row = Row::error("KL-X", Mode::Enforce);
    let (_, rest) = without_ts(&row.line());
    assert_eq!(
        rest,
        "\",\"check\":\"KL-X\",\"verdict\":\"error\",\"mode\":\"enforce\",\"tool\":\"\",\
         \"session\":\"\",\"cwd\":\"\"}\n"
    );
}

#[test]
fn an_oversized_row_drops_its_detail_and_is_written_in_ascii() {
    let mut detail = Map::new();
    detail.insert("note".into(), Value::String("x".repeat(PIPE_BUF)));
    let row = Row::about(
        "KL-X",
        "deny",
        Mode::Enforce,
        &call("Bash", "", "/é"),
        Some(detail),
    );
    let line = row.line();
    assert!(line.len() <= PIPE_BUF);
    let (_, rest) = without_ts(&line);
    assert!(
        rest.ends_with("\"cwd\":\"/\\u00e9\",\"detail_truncated\":true}\n"),
        "{rest}"
    );
    // At the boundary the detail is kept.
    let small = Row::about("KL-X", "deny", Mode::Enforce, &call("Bash", "", ""), None);
    let room = PIPE_BUF - small.line().len() - "\"detail\":{\"note\":\"\"},".len();
    let mut detail = Map::new();
    detail.insert("note".into(), Value::String("x".repeat(room)));
    let exact = Row::about(
        "KL-X",
        "deny",
        Mode::Enforce,
        &call("Bash", "", ""),
        Some(detail),
    );
    assert_eq!(exact.line().len(), PIPE_BUF);
    assert!(!exact.line().ends_with(b"\"detail_truncated\":true}\n"));
}

#[test]
fn ascii_escaping_is_pythons() {
    assert_eq!(ascii_escaped("a\u{e9}\u{1f600}"), "a\\u00e9\\ud83d\\ude00");
}

#[test]
fn rows_append_to_a_private_file_in_a_private_directory() {
    let root = std::env::temp_dir().join(format!("keyless-hook-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let log = LogFile::at(root.join("state").join("hook-decisions.jsonl"));
    log.record(&Row::error("KL-A", Mode::Enforce));
    log.record(&Row::error("KL-B", Mode::Observe));
    let text = std::fs::read_to_string(log.path()).unwrap();
    let rows: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["check"], "KL-A");
    assert_eq!(rows[1]["mode"], "observe");
    let file_mode = std::fs::metadata(log.path()).unwrap().permissions().mode() & 0o777;
    let dir_mode = std::fs::metadata(root.join("state"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!((file_mode, dir_mode), (0o600, 0o700));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_log_that_cannot_be_written_is_silent() {
    let log = LogFile::at("/dev/null/cannot/exist.jsonl".into());
    log.record(&Row::error("KL-A", Mode::Enforce));
}
