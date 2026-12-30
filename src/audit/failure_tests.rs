//! The failures a `run` row carries: masked, bounded, and invisible to the
//! chain and to every row that has none.

use super::torn_tests::{row, temp_path, write_log};
use super::{AuditLog, Event, Failure, GENESIS, MAX_LINE_BYTES, MAX_REASON_CHARS};
use crate::State;
use crate::mask::Masker;
use crate::secret::Secret;

fn degraded(argv: &[String], failures: Vec<Failure>, masker: &Masker) -> Event {
    let names = (0..failures.len())
        .map(|nth| format!("DECOY_{nth}"))
        .collect();
    Event::new("run", State::Degraded, Vec::new(), argv, masker)
        .with_unresolved(names)
        .with_failures(failures, masker)
}

fn written(log: &AuditLog, path: &std::path::Path, event: &Event) -> (serde_json::Value, usize) {
    log.append(event).expect("append");
    let raw = std::fs::read_to_string(path).expect("read");
    let line = raw.lines().last().expect("a row");
    (
        serde_json::from_str(line).expect("a row is JSON"),
        line.len(),
    )
}

#[test]
fn a_value_straddling_the_clip_is_masked_whole() {
    // Clipping first would leave the head of the value, which the masker no
    // longer recognises.
    let value = "decoy-value-across-the-clip-0001";
    let secret = Secret::new(value.to_owned());
    let masker = Masker::from_secrets([("DECOY", &secret)]);
    let reason = format!("{}{value}", "x".repeat(MAX_REASON_CHARS - 12));
    let path = temp_path("failure-clip");
    let log = AuditLog::new(path.clone());
    let failures = vec![Failure::new("DECOY_0", "backend", &reason)];
    let (row, _) = written(&log, &path, &degraded(&[], failures, &masker));
    let said = row["failures"][0]["reason"].as_str().expect("a reason");
    assert!(!said.contains(&value[..8]), "{said}");
}

#[test]
fn many_long_failures_fit_one_row_keep_every_kind_and_leave_argv_alone() {
    let failures = (0..33)
        .map(|nth| Failure::new(&format!("DECOY_{nth}"), "unavailable", &"y".repeat(400)))
        .collect();
    let argv = ["psql".to_owned(), "--list".to_owned()];
    let path = temp_path("failure-many");
    let log = AuditLog::new(path.clone());
    let (row, bytes) = written(&log, &path, &degraded(&argv, failures, &Masker::new()));

    assert!(bytes <= MAX_LINE_BYTES, "row was {bytes} bytes");
    let kept = row["failures"].as_array().expect("failures");
    assert_eq!(kept.len(), 33);
    assert!(kept.iter().all(|failure| failure["kind"] == "unavailable"));
    assert!(kept[0]["reason"].is_string(), "{row}");
    assert_eq!(row["argv"], serde_json::json!(argv));
}

#[test]
fn a_row_too_big_for_its_names_still_says_one_kind() {
    let failures = (0..64)
        .map(|nth| Failure::new(&format!("{nth}{}", "N".repeat(500)), "backend", "why"))
        .collect();
    let path = temp_path("failure-huge");
    let log = AuditLog::new(path.clone());
    let (row, bytes) = written(&log, &path, &degraded(&[], failures, &Masker::new()));
    assert!(bytes <= MAX_LINE_BYTES, "row was {bytes} bytes");
    assert_eq!(row["failures"][0]["kind"], "backend");
}

#[test]
fn the_chain_verifies_across_rows_from_before_and_after() {
    let path = temp_path("failure-chain");
    let first = row(1, GENESIS, "one");
    let log = write_log(&path, std::slice::from_ref(&first));
    let failures = vec![Failure::new("DECOY_0", "unavailable", "no answer")];
    log.append(&degraded(&[], failures, &Masker::new()))
        .expect("append");
    log.append(&super::torn_tests::event("after"))
        .expect("append");
    assert_eq!(log.verify().expect("the chain verifies").rows, 3);

    let raw = std::fs::read_to_string(&path).expect("read");
    let last = raw.lines().last().expect("a row");
    assert!(
        !last.contains("failures"),
        "a row with no failure grew a field: {last}"
    );
}
