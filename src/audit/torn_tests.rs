//! How `verify` reads a torn line, and the fake rows every audit test builds
//! one from.
//!
//! The torn-line fixtures are built here from fake rows, in the exact shape the
//! version 1 writer left: a whole row with no newline, and the next row on the
//! same line. The row after such a line chains to the line's FIRST row, because
//! the version 1 tail reader took the first hash on the last line.

use std::path::PathBuf;

use super::{AuditError, AuditLog, Event, GENESIS, chain_hash};
use crate::State;
use crate::mask::Masker;

pub(crate) fn temp_path(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "keyless-torn-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("temp dir");
    path.push("audit.jsonl");
    path
}

/// A fake row of schema `v`, chained to `prev`, in the layout `render` writes.
pub(crate) fn row(v: u32, prev: &str, tag: &str) -> String {
    let payload = format!(
        "\"v\":{v},\"ts\":\"2000-01-01T00:00:00.000Z\",\"ts_ms\":0,\"verb\":\"run\",\
         \"state\":\"DEGRADED\",\"cwd\":\"/fixture\",\"names\":[],\"unresolved\":[\"FAKE\"],\
         \"argv\":[\"{tag}\"],\"argv_truncated\":false,\"exit_code\":2,\"prev\":\"{prev}\"}}"
    );
    format!("{{\"hash\":\"{}\",{payload}", chain_hash(prev, &payload))
}

pub(crate) fn hash(row: &str) -> &str {
    &row[9..9 + 64]
}

pub(crate) fn write_log(path: &PathBuf, lines: &[String]) -> AuditLog {
    let mut body = lines.join("\n");
    body.push('\n');
    std::fs::write(path, body).expect("write fixture");
    AuditLog::new(path.clone())
}

pub(crate) fn event(tag: &str) -> Event {
    Event::new("run", State::Injected, vec![], &[tag], &Masker::new())
}

/// The shape of the line in the issue: rows 1, (2 3) on one line, 4 chained to 2.
fn legacy_torn(path: &PathBuf) -> (AuditLog, [String; 4]) {
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let r4 = row(1, hash(&r2), "four");
    let log = write_log(path, &[r1.clone(), format!("{r2}{r3}"), r4.clone()]);
    (log, [r1, r2, r3, r4])
}

fn broken_at(log: &AuditLog, line: usize) -> String {
    match log.verify() {
        Err(AuditError::Chain { line: at, detail }) => {
            assert_eq!(at, line, "broken at the wrong line: {detail}");
            detail
        }
        other => panic!("expected a broken chain at line {line}, got {other:?}"),
    }
}

#[test]
fn the_fixture_rows_chain_like_real_rows() {
    // The control for every fixture below: three fake rows on three lines
    // verify, with nothing torn.
    let path = temp_path("fixture");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let verified = write_log(&path, &[r1, r2, r3]).verify().expect("verify");
    assert_eq!((verified.rows, verified.torn), (3, vec![]));
}

#[test]
fn a_torn_line_of_whole_rows_is_reported_and_the_chain_verifies_across_it() {
    let path = temp_path("torn");
    let (log, _) = legacy_torn(&path);
    let verified = log.verify().expect("a torn line is not tampering");
    assert_eq!(verified.rows, 4);
    assert_eq!(verified.torn, vec![2]);
}

#[test]
fn the_row_after_a_torn_line_may_chain_to_its_last_row() {
    let path = temp_path("torn-linear");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let r4 = row(1, hash(&r3), "four");
    let verified = write_log(&path, &[r1, format!("{r2}{r3}"), r4])
        .verify()
        .expect("verify");
    assert_eq!((verified.rows, verified.torn), (4, vec![2]));
}

#[test]
fn the_fork_a_torn_line_allows_lasts_one_line() {
    let path = temp_path("fork-once");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let r4 = row(1, hash(&r3), "four");
    let r5 = row(1, hash(&r2), "five");
    let log = write_log(&path, &[r1, format!("{r2}{r3}"), r4, r5]);
    assert_eq!(broken_at(&log, 4), "hash does not match the row contents");
}

#[test]
fn a_tampered_row_inside_a_torn_line_is_broken() {
    let path = temp_path("torn-tamper");
    let (_, [r1, r2, r3, r4]) = legacy_torn(&path);
    let edited = r3.replace("\"three\"", "\"THREE\"");
    assert_ne!(edited, r3, "the fixture edited nothing");
    let log = write_log(&path, &[r1, format!("{r2}{edited}"), r4]);
    assert_eq!(broken_at(&log, 2), "hash does not match the row contents");
}

#[test]
fn a_row_cut_by_another_row_is_broken() {
    // A mid-row interleave: one writer's row split around another's.
    let path = temp_path("interleave");
    let (_, [r1, r2, r3, r4]) = legacy_torn(&path);
    let line = format!("{}{r3}{}", &r2[..100], &r2[100..]);
    let log = write_log(&path, &[r1, line, r4]);
    assert_eq!(broken_at(&log, 2), "hash does not match the row contents");
}

#[test]
fn whole_rows_on_one_line_that_do_not_chain_in_order_are_broken() {
    let path = temp_path("torn-unchained");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let stray = row(1, GENESIS, "stray");
    let r4 = row(1, hash(&r2), "four");
    let log = write_log(&path, &[r1, format!("{r2}{stray}"), r4]);
    assert_eq!(
        broken_at(&log, 2),
        "a line holds whole rows that do not chain in order"
    );
}

#[test]
fn a_torn_line_whose_first_row_does_not_chain_into_the_log_is_broken() {
    let path = temp_path("torn-detached");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, GENESIS, "two");
    let r3 = row(1, hash(&r2), "three");
    let log = write_log(&path, &[r1, format!("{r2}{r3}")]);
    assert_eq!(
        broken_at(&log, 2),
        "a line holds whole rows that do not chain in order"
    );
}

#[test]
fn a_torn_line_after_a_version_two_row_is_broken() {
    let path = temp_path("torn-after-v2");
    let r1 = row(2, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let log = write_log(&path, &[r1, format!("{r2}{r3}")]);
    assert!(broken_at(&log, 2).contains("schema v2"));
}

#[test]
fn a_torn_line_holding_a_version_two_row_is_broken() {
    let path = temp_path("torn-holds-v2");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(2, hash(&r2), "three");
    let log = write_log(&path, &[r1, format!("{r2}{r3}")]);
    assert!(broken_at(&log, 2).contains("schema v2"));
}

#[test]
fn the_anchor_may_name_a_row_on_a_torn_line() {
    let path = temp_path("torn-anchor");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let log = write_log(&path, &[r1, format!("{r2}{r3}")]);
    super::anchor::write(&path, super::MODE_PRIVATE, hash(&r3)).expect("anchor");
    let verified = log.verify().expect("the anchored row is on the torn line");
    assert_eq!((verified.rows, verified.torn), (3, vec![2]));
}
