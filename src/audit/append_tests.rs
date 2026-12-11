//! One write per row, the newline a crash left out, and the bounded lock.

use std::io::{self, Write};
use std::sync::mpsc;
use std::time::Duration;

use super::torn_tests::{event, hash, row, temp_path, write_log};
use super::{AuditError, AuditLog, GENESIS, emit, framed};

/// Records every `write` call, and accepts at most `limit` bytes per call.
struct Recorder {
    calls: Vec<Vec<u8>>,
    limit: usize,
}

impl Write for Recorder {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let taken = buf.len().min(self.limit);
        self.calls.push(buf[..taken].to_vec());
        Ok(taken)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_row_and_its_newline_leave_in_one_write() {
    let mut out = Recorder {
        calls: Vec::new(),
        limit: usize::MAX,
    };
    emit(&mut out, &framed("{\"hash\":\"x\"}", true)).expect("emit");
    assert_eq!(
        out.calls,
        vec![b"{\"hash\":\"x\"}\n".to_vec()],
        "a row must reach the file as one write that carries its own newline"
    );
}

#[test]
fn a_short_write_is_an_error_and_never_a_second_write() {
    let mut out = Recorder {
        calls: Vec::new(),
        limit: 4,
    };
    let error = emit(&mut out, b"0123456789\n").expect_err("a short write must be reported");
    assert!(error.to_string().contains("short write"), "{error}");
    assert_eq!(
        out.calls.len(),
        1,
        "the rest of the row was written separately"
    );
}

#[test]
fn a_row_left_without_its_newline_does_not_join_the_next() {
    // The root cause, replayed: the version 1 writer died between the row and
    // its newline. The next append must start its own line and chain to that row.
    let path = temp_path("no-newline");
    let log = AuditLog::new(path.clone());
    log.append(&event("first")).expect("append");
    let raw = std::fs::read_to_string(&path).expect("read");
    let first = raw.trim_end_matches('\n').to_owned();
    std::fs::write(&path, &first).expect("drop the newline");

    log.append(&event("second"))
        .expect("append after an open line");

    let raw = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 2, "the second row joined the first: {raw}");
    assert!(
        lines[1].contains(&format!("\"prev\":\"{}\"", hash(&first))),
        "the second row does not chain to the first"
    );
    let verified = log.verify().expect("verify");
    assert_eq!((verified.rows, verified.torn), (2, vec![]));
}

#[test]
fn an_append_after_a_torn_tail_chains_to_its_last_row() {
    // Taking the line's first hash is what forked the chain in the issue.
    let path = temp_path("torn-tail");
    let r1 = row(1, GENESIS, "one");
    let r2 = row(1, hash(&r1), "two");
    let r3 = row(1, hash(&r2), "three");
    let log = write_log(&path, &[r1, format!("{r2}{r3}")]);

    log.append(&event("after")).expect("append");

    let raw = std::fs::read_to_string(&path).expect("read");
    let last = raw.lines().last().expect("a row");
    assert!(
        last.contains(&format!("\"prev\":\"{}\"", hash(&r3))),
        "the append did not chain to the last row on the torn line"
    );
    let verified = log.verify().expect("verify");
    assert_eq!((verified.rows, verified.torn), (4, vec![2]));
}

#[test]
fn a_new_row_is_schema_version_two() {
    let path = temp_path("v2");
    let log = AuditLog::new(path.clone());
    log.append(&event("v2")).expect("append");
    let raw = std::fs::read_to_string(&path).expect("read");
    assert!(raw[75..].starts_with("\"v\":2,"), "{}", &raw[..90]);
}

#[test]
fn an_append_that_cannot_take_the_lock_writes_nothing_and_says_so() {
    let path = temp_path("locked");
    let log = AuditLog::new(path.clone()).with_lock_wait(Duration::from_millis(50));
    log.append(&event("before")).expect("append");
    let before = std::fs::read(&path).expect("read");

    let holder = std::fs::File::open(&path).expect("open");
    holder.lock().expect("hold the lock");

    let (sent, received) = mpsc::channel();
    let writer = log.clone();
    std::thread::spawn(move || {
        let _ = sent.send(writer.append(&event("while-locked")));
    });
    let result = received
        .recv_timeout(Duration::from_secs(10))
        .expect("an append blocked on a held lock instead of giving up its row");
    assert!(
        matches!(result, Err(AuditError::Locked { .. })),
        "expected Locked, got {result:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("read"),
        before,
        "a writer without the lock wrote anyway, which forks the chain"
    );

    // The control: the same append succeeds once the lock is released.
    holder.unlock().expect("release");
    log.append(&event("after")).expect("append after release");
    assert_eq!(log.verify().expect("verify").rows, 2);
}
