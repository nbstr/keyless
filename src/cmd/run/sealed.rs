//! A sealed run's output: counted, then dropped.
//!
//! `keyless run --sealed` exists for the command whose output must not reach
//! its caller at all — not redacted, withheld. Masking is a filter and stops
//! only the values keyless itself injected; a sealed run's command may print
//! a value keyless never saw (a vendor CLI's own variable table, a key read
//! from a pipe), so no filter could be trusted with it. These counters are
//! the only reader of the child's two pipes, and they write nothing anywhere:
//! a byte the child prints is added to a count and forgotten.
//!
//! What the caller gets back is [`Withheld::line`], whose shape is fixed —
//! the exit code and two byte counts, nothing the child chose — and the
//! child's exit code. Verifying a sealed command's effect is therefore done by
//! exit code: `grep -q`, `test`, `[ … ]` inside the sealed command.

use std::io::{self, Read};
use std::process::Child;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use super::PUMP_DRAIN_GRACE;
use crate::NAME;

/// How much of a sealed child's output was withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Withheld {
    /// Bytes the child wrote to its stdout.
    pub stdout: u64,
    /// Bytes the child wrote to its stderr.
    pub stderr: u64,
    /// Whether something the child started still held a stream open when the
    /// counts were read, so more may have been written — and withheld — since.
    pub still_open: bool,
}

impl Withheld {
    /// The one line a sealed run prints about its child, on stderr.
    ///
    /// Its shape is fixed and every field in it is a number this process
    /// measured, so nothing the child wrote can appear in it.
    #[must_use]
    pub fn line(&self, exit_code: i32) -> String {
        let open = if self.still_open {
            "; a process the child started still holds its output open"
        } else {
            ""
        };
        format!(
            "{NAME}: sealed — exit {exit_code}; withheld {} bytes of stdout and {} bytes of \
             stderr{open}",
            self.stdout, self.stderr
        )
    }
}

/// One of the child's two pipes, read by a counter.
type Stream = Box<dyn Read + Send>;

/// The counters on one sealed child's pipes.
pub(super) struct Counters {
    stdout: Arc<AtomicU64>,
    stderr: Arc<AtomicU64>,
    done: mpsc::Receiver<()>,
    started: usize,
}

/// Take the child's two pipes and start one counter on each.
///
/// A counter the OS refuses a thread for is replaced by nothing at all: the
/// pipe is dropped, the child's next write to it fails with `EPIPE`, and its
/// bytes are still withheld — the seal does not depend on a counter running.
pub(super) fn count(child: &mut Child) -> Counters {
    let (finished, done) = mpsc::channel::<()>();
    let stdout = Arc::new(AtomicU64::new(0));
    let stderr = Arc::new(AtomicU64::new(0));
    let mut started = 0_usize;
    let streams: [(Option<Stream>, &Arc<AtomicU64>); 2] = [
        (child.stdout.take().map(|s| Box::new(s) as Stream), &stdout),
        (child.stderr.take().map(|s| Box::new(s) as Stream), &stderr),
    ];
    for (stream, total) in streams {
        let Some(stream) = stream else { continue };
        let total = Arc::clone(total);
        let finished = finished.clone();
        let body = move || {
            let _ = discard(stream, &total);
            let _ = finished.send(());
        };
        // A refused thread drops the closure, and the pipe it owned, with the
        // error.
        if thread::Builder::new()
            .name("keyless-seal".to_owned())
            .spawn(body)
            .is_ok()
        {
            started += 1;
        }
    }
    Counters {
        stdout,
        stderr,
        done,
        started,
    }
}

/// Read `stream` to its end, adding each read's size to `total` and keeping
/// none of the bytes.
fn discard(mut stream: Stream, total: &AtomicU64) -> io::Result<()> {
    let mut buf = [0_u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                total.fetch_add(n as u64, Ordering::SeqCst);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

impl Counters {
    /// Wait for both counters to reach end-of-stream, for at most
    /// [`PUMP_DRAIN_GRACE`], then read the counts.
    ///
    /// Bounded for the reason the masking filters are: a grandchild can hold a
    /// pipe open long after the child is reaped. A counter still reading at the
    /// deadline is abandoned, and the line says so.
    pub(super) fn drain(self) -> Withheld {
        let deadline = std::time::Instant::now() + PUMP_DRAIN_GRACE;
        let mut still_open = false;
        for _ in 0..self.started {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if self.done.recv_timeout(left).is_err() {
                still_open = true;
                break;
            }
        }
        Withheld {
            stdout: self.stdout.load(Ordering::SeqCst),
            stderr: self.stderr.load(Ordering::SeqCst),
            still_open,
        }
    }
}
