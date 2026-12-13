//! A descriptor nobody closes, and nobody drains.
//!
//! [`hostile`](../hostile.rs) carries the threat model; this group is what
//! happens AFTER the spawn, and it is the one group whose cases can hang with
//! every secret resolved and the child itself already gone. A pipe holds one
//! buffer: whoever is left holding an end decides when the other side's read or
//! write returns, and `keyless` is not that process.
//!
//! Two of the three drive the real binary, because only the process can prove
//! the process exits. The third drives the store WRITE path directly, since
//! `capture_with_input` is how a credential goes INTO a backend and is the one
//! place in the crate where a blocking write is carrying plaintext.

mod support;

use std::path::Path;
use std::time::{Duration, Instant};

use keyless::store::exec::{CaptureError, capture_with_input};

use support::{DECOY_VALUE, PATIENCE, Stub, keychain_stub_config, scratch, within};

/// How long a marker another process owes us is waited for.
///
/// It separates no two behaviours, so it cannot be set to a number that makes a
/// broken thing look sound — only to one that reports too early. See
/// [`appeared`].
const MARKER_PATIENCE: Duration = Duration::from_secs(20);

/// Wait for a marker file another process writes, and say whether it arrived.
///
/// # Why waiting and sampling are different questions
///
/// A file a SEPARATE process creates is an EVENT, not a deadline. That process
/// is racing nothing and will get there; what varies is when it is scheduled,
/// and on a machine with more runnable work than it has cores that can be long
/// after the call which raced it has already returned. Asking `exists()` once
/// asks whether the event had happened by one particular instant, which is a
/// question about the machine's load. Asking here asks whether it happened at
/// all, which is the question the fixture actually has.
///
/// That distinction is the whole difference between a check that reds under
/// contention and one that does not, and it is not the same trade as widening a
/// threshold. [`MARKER_PATIENCE`] sits between nothing: a marker that is coming
/// arrives, and one that is not coming never does. The number only has to be
/// longer than a scheduling delay and shorter than the case's own [`within`]
/// bound, and a wrong guess in either direction is visible as a red rather than
/// as a wrong answer.
fn appeared(marker: &Path) -> bool {
    let started = Instant::now();
    while started.elapsed() < MARKER_PATIENCE {
        if marker.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    marker.exists()
}

// -------------------------------------------------------------------------
// After the spawn: hangs where the child DID run and `keyless` never returned.
// -------------------------------------------------------------------------

#[test]
fn a_backgrounded_grandchild_does_not_hold_the_process_open() {
    within(
        PATIENCE,
        "a_backgrounded_grandchild_does_not_hold_the_process_open",
        || {
            // The masked-pipes path. `sh` exits at once; the `sleep` it backgrounded
            // inherits the pipes and keeps them open, so the masking filters never see
            // end-of-file. Measured: 300 s. No secret: 0.20 s. A real pty: 0.01 s — so
            // the hang belongs to masking plus pipes, which is what every non-tty
            // caller gets: a CI job, a script, an agent's shell call.
            //
            // **Through the real binary, and that is load-bearing.** Bounding the drain
            // inside `run` is only half of it: a filter abandoned at the deadline is
            // still holding whatever it locked, so the first version of this fix moved
            // the hang from `run` into `main`'s closing `stdout().flush()` and a
            // library-level test saw nothing. Only the process can prove the process
            // exits.
            //
            // stdout goes to a FILE rather than a pipe for the same reason: `Command`'s
            // own `output()` waits for the pipe to reach end-of-file, so the harness
            // would inherit exactly the hang under test and report it as its own.
            let dir = scratch("backgrounded-grandchild");
            let marker = dir.join("witness");
            let config = keychain_stub_config(&dir, &Stub::Returns(DECOY_VALUE), r#"{"DECOY":{}}"#);
            let sink = std::fs::File::create(dir.join("out")).expect("create the sink");

            let started = Instant::now();
            let status = std::process::Command::new(env!("CARGO_BIN_EXE_keyless"))
                .args([
                    "--config",
                    &config.display().to_string(),
                    "--no-audit",
                    "run",
                ])
                .args(["-s", "DECOY", "--"])
                .args([
                    "/bin/sh",
                    "-c",
                    &format!("printf ran > '{}'; sleep 45 &", marker.display()),
                ])
                .stdout(std::process::Stdio::from(sink))
                .status()
                .expect("the binary must run");
            let elapsed = started.elapsed();

            assert_eq!(
                std::fs::read_to_string(&marker).ok().as_deref(),
                Some("ran"),
                "the child did not run"
            );
            assert_eq!(
                status.code(),
                Some(0),
                "the child's exit code must come back"
            );
            assert!(
                elapsed < Duration::from_secs(20),
                "the process did not exit until its grandchild did: {elapsed:?}"
            );
        },
    );
}

#[test]
fn the_output_of_a_child_that_exits_normally_is_not_truncated() {
    within(
        Duration::from_secs(120),
        "the_output_of_a_child_that_exits_normally_is_not_truncated",
        || {
            // That the bounded drain does not eat ordinary output — 100,000 lines,
            // ~1.2 MB, through the masking filters and out the other side intact.
            //
            // **This is NOT a control on the grace length, and saying so is the point.**
            // It was written as one, and the mutation refuted it: cutting
            // `PUMP_DRAIN_GRACE` from two seconds to one NANOSECOND leaves this test
            // green, at 4,000 lines and at 100,000 alike. Raising the volume cannot fix
            // that, because volume is not what is at stake.
            //
            // A pipe holds one buffer. A child writing more than that BLOCKS until the
            // filter drains it, so by the time the child exits — which is the only
            // thing `child.wait()` is waiting for — at most one buffer is still in
            // flight, whatever the total. The filters flush that in far less time than
            // `run` spends writing an audit row and returning.
            //
            // So the two-second grace is generous rather than load-bearing: what
            // protects a normal run's output is backpressure, and the grace exists only
            // for the abnormal case where a grandchild holds the pipe open forever.
            // Both facts are worth knowing, and neither is what a green tick here says.
            // Through the real binary, because a library-level test writes to this
            // process's own stdout and cannot count what arrived.
            let dir = scratch("drain-keeps-output");
            let sink = dir.join("out");
            let config = keychain_stub_config(&dir, &Stub::Returns(DECOY_VALUE), r#"{"DECOY":{}}"#);

            let out = std::fs::File::create(&sink).expect("create the sink");
            let status = std::process::Command::new(env!("CARGO_BIN_EXE_keyless"))
                .args([
                    "--config",
                    &config.display().to_string(),
                    "--no-audit",
                    "run",
                ])
                .args(["-s", "DECOY", "--"])
                .args([
                    "/bin/sh",
                    "-c",
                    "i=0; while [ $i -lt 100000 ]; do echo line-$i; i=$((i+1)); done",
                ])
                .stdout(std::process::Stdio::from(out))
                .status()
                .expect("the binary must run");

            assert!(status.success());
            let lines = std::fs::read_to_string(&sink)
                .expect("read the sink")
                .lines()
                .count();
            assert_eq!(lines, 100_000, "output was truncated by the drain");
        },
    );
}

// -------------------------------------------------------------------------
// The write path: a backend that takes the value and never reads it.
// -------------------------------------------------------------------------

/// The deadline this case drives, and it is deliberately not a tight one.
///
/// # The deadline under test also kills the fixture
///
/// The holder can only take the read end once the shell has STARTED and forked
/// it, and the shell it is forked from is the process this deadline kills. So a
/// deadline shorter than a process start is one that destroys the fixture
/// before it exists: nothing ever holds the pipe, the marker is never written,
/// and the case reports a missing fixture — correctly, and about nothing — every
/// time the machine is busy enough that starting a shell takes longer than the
/// bound. That is what a fraction of a second bought, and no amount of waiting
/// for the marker afterwards recovers it, because the process that would have
/// written it was killed before it was forked.
///
/// The value is therefore chosen to be far longer than a process start rather
/// than as short as the property allows. Nothing below is a measurement of this
/// number: the property is that the write ends at THIS deadline instead of at
/// the reader's convenience, and every bound below is expressed as a multiple of
/// it so that the case says the same thing whatever it is set to.
const WRITE_DEADLINE: Duration = Duration::from_secs(5);

/// How long the holder keeps the read end if nobody tells it to let go.
///
/// Long enough that the property assertion below cannot be satisfied by waiting
/// the holder out — an unbounded write reports the elapsed time as this number,
/// which is a red test with a sentence rather than a suite that never returns.
/// Short enough that a crashed run leaves nothing lingering for long.
const HOLDER_SECONDS: u64 = 75;

#[test]
fn a_backend_that_never_reads_its_stdin_is_bounded_by_the_deadline() {
    within(
        Duration::from_secs(180),
        "a_backend_that_never_reads_its_stdin_is_bounded_by_the_deadline",
        || {
            // `capture_with_input` is how a credential reaches a backend that WRITES:
            // `security add-generic-password -w` and `pass-cli item create
            // --from-template -` both take theirs on stdin, because a value in argv is
            // readable from the process table. So this is the one place in the crate
            // where plaintext sits inside a syscall — and a pipe nobody empties fills
            // at one buffer, after which a blocking write never returns.
            //
            // The fixture keeps the read end open in a process `keyless` never learns
            // about. That is the whole test. Without it the kill at the deadline closes
            // the pipe as a SIDE EFFECT, the write ends on its own, and the case passes
            // against a completely unbounded write while proving nothing — which is
            // what it did on macOS, where `/bin/sh -c` execs the command so the child
            // is the only reader. Debian's dash forks, and the same case hung there
            // instead. Neither behaviour is relied on below.
            let dir = scratch("stdin-never-drained");
            let holding = dir.join("holding");
            let released = dir.join("released");
            let stop = dir.join("stop");

            // POSIX assigns /dev/null to an asynchronous list's stdin BEFORE its
            // explicit redirections (XCU 2.9.4), so fd 3 is how the holder gets the
            // real pipe rather than /dev/null. The shell then closes fd 3 and EXECs a
            // sleep on /dev/null: the process `keyless` kills holds no end of the pipe
            // at all, on either platform, and the holder is the only reader left.
            let script = format!(
                "exec 3<&0\n\
             {{ : > '{holding}'\n\
             i=0\n\
             while [ ! -f '{stop}' ] && [ \"$i\" -lt {HOLDER_SECONDS} ]; do\n\
               sleep 1\n\
               i=$((i+1))\n\
             done\n\
             : > '{released}'\n\
             }} <&3 &\n\
             exec 3<&-\n\
             exec sleep 45 < /dev/null\n",
                holding = holding.display(),
                stop = stop.display(),
                released = released.display(),
            );

            // Larger than any pipe buffer, so the write cannot land in the buffer alone
            // and has to wait for a reader that never comes.
            let total = 512 * 1024;
            let payload = vec![b'y'; total];

            let started = Instant::now();
            let outcome = {
                let mut command = std::process::Command::new("/bin/sh");
                command.args(["-c", &script]);
                capture_with_input(command, WRITE_DEADLINE, &payload)
            };
            let elapsed = started.elapsed();

            // The fixture is checked before the property it enables. A holder that
            // never started would make everything below pass against an unbounded
            // write, which is exactly the failure this case exists to stop repeating.
            //
            // WAITED FOR rather than sampled, and that is the second half of what
            // [`WRITE_DEADLINE`] is about. The holder takes the read end at the FORK,
            // before its first command runs, and writing the marker is that first
            // command — so the descriptor is held from an instant this test cannot
            // observe, and the marker says only when the holder was next scheduled.
            // Sampling it the moment the write ends asks whether the holder had been
            // scheduled by then, which is a question about the machine's load;
            // [`appeared`] asks whether it ran at all, which is the fixture's.
            assert!(
                appeared(&holding),
                "the holder never took the read end, so nothing was holding the pipe \
             open and this case proves nothing"
            );

            // The property, stated as a multiple of the deadline rather than as a
            // number of its own: a write that waits for the READER rather than for
            // the DEADLINE has the holder's whole lifetime to run into, so it lands
            // here with a number rather than hanging the suite.
            assert!(
                elapsed < WRITE_DEADLINE * 5,
                "the deadline did not reach the write: a {WRITE_DEADLINE:?} bound \
             took {elapsed:?}"
            );

            // The second half of the fixture check, and it is only meaningful once the
            // assertion above has passed: at one deadline the holder cannot have
            // finished unless it never ran at all.
            assert!(
                !released.exists(),
                "the holder let go before the deadline, so the pipe was closed by \
             something other than the bound under test"
            );

            // And the mechanical proof that the pipe really was still open. These two
            // outcomes are distinguishable and they say opposite things about the
            // fixture: bytes still outstanding means the write stalled against a live
            // reader that never read, while `TimedOut` would mean the pipe had broken
            // and the write finished on its own — the vacuous shape.
            let error = outcome.expect_err("a value nobody read must not read as a success");
            match error {
                CaptureError::InputNotRead { sent, total: asked } => {
                    assert_eq!(asked, total);
                    assert!(
                        sent > 0 && sent < asked,
                        "the write neither started nor stalled: {sent} of {asked} bytes"
                    );
                }
                other => panic!(
                    "expected the unread input to be named; a plain timeout here means \
                 the read end had closed and the fixture was vacuous: {other:?}"
                ),
            }

            // Let the holder go rather than leaving it to age out.
            let _ = std::fs::write(&stop, b"");
        },
    );
}
