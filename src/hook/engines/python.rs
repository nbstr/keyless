//! The Python engine as a child process, bounded by the call's deadline.
//!
//! It runs as its registration ran it: `python3 <engine> --registered-timeout
//! <seconds>`, `python3` found on this process's `PATH`, with the payload on
//! stdin and this process's environment and working directory. Its stderr is
//! this process's, so an engine that fails to import says why where it always
//! did.
//!
//! Its answer is kept exactly as Python's own fail-open has it: stdout counts
//! only when the engine exited 0, and an engine that exits non-zero, dies on a
//! signal or is killed gives no opinion and the call goes through. That is not
//! a reason for the Rust engine to decide instead. The Rust engine decides only
//! when no Python engine was found or the child could not be started at all.
//!
//! At the deadline the child is killed, by its own handle, and the caller
//! writes the deadline's refusal: the child's own deadline is measured from its
//! own start, which is later than this process's, so it would answer too late.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::super::Request;
use super::super::deadline::Refusal;
use super::super::decisions::{LogFile, Sink};

/// The interpreter, found on `PATH` as the registration found it.
pub const INTERPRETER: &str = "python3";

/// How often the reader checks whether the child has exited once its stdout
/// has closed.
const REAP_POLL: Duration = Duration::from_millis(1);

/// What the Python engine did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It exited 0, having written these bytes.
    Answered(Vec<u8>),
    /// It exited otherwise. Its stdout is not an answer.
    Failed(Option<ExitStatus>),
    /// It was still running at the deadline and was killed.
    Deadline,
}

/// A running Python engine.
pub struct Running {
    child: Arc<Mutex<Child>>,
    done: Receiver<(Vec<u8>, Option<ExitStatus>)>,
}

/// `ms` as the decimal seconds `--registered-timeout` reads back to `ms`.
#[must_use]
pub fn seconds(ms: u64) -> String {
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

/// Start the engine at `engine` on `stdin`.
///
/// # Errors
///
/// The child could not be started: no `python3` on `PATH`, or no process to be
/// had. The caller treats that as no Python engine.
pub fn spawn(engine: &Path, registered_ms: u64, stdin: &[u8]) -> std::io::Result<Running> {
    let mut child = Command::new(INTERPRETER)
        .arg(engine)
        .arg(super::super::deadline::FLAG)
        .arg(seconds(registered_ms))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let input = child.stdin.take();
    let output = child.stdout.take();
    let child = Arc::new(Mutex::new(child));

    let payload = stdin.to_vec();
    let _ = std::thread::Builder::new()
        .name("keyless-hook-python-stdin".to_owned())
        .spawn(move || {
            // A child that exits without reading closes the pipe; that is its
            // answer, and the write's error is not.
            if let Some(mut input) = input {
                let _ = input.write_all(&payload);
            }
        });

    let (send, done) = mpsc::channel();
    let reaper = Arc::clone(&child);
    std::thread::Builder::new()
        .name("keyless-hook-python-stdout".to_owned())
        .spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut output) = output {
                let _ = output.read_to_end(&mut bytes);
            }
            // Reap without holding the lock across a blocking wait, so the
            // deadline can always take it and kill.
            let status = loop {
                let polled = reaper
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .try_wait();
                match polled {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) => std::thread::sleep(REAP_POLL),
                    Err(_) => break None,
                }
            };
            let _ = send.send((bytes, status));
        })
        .inspect_err(|_| kill(&child))?;
    Ok(Running { child, done })
}

fn kill(child: &Mutex<Child>) {
    let mut child = child.lock().unwrap_or_else(PoisonError::into_inner);
    // `Child::kill` signals nothing once the child has been reaped, so the
    // pid it would signal can never be another process's.
    let _ = child.kill();
    let _ = child.wait();
}

impl Running {
    /// Wait for the engine until `at`, killing it then.
    #[must_use]
    pub fn wait_until(self, at: Instant) -> Outcome {
        match self
            .done
            .recv_timeout(at.saturating_duration_since(Instant::now()))
        {
            Ok((bytes, Some(status))) if status.success() => Outcome::Answered(bytes),
            Ok((_, status)) => Outcome::Failed(status),
            Err(_) => {
                kill(&self.child);
                Outcome::Deadline
            }
        }
    }
}

/// Write `bytes` to stdout, once, and flush.
pub fn emit(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

/// Write what `outcome` answers: the engine's bytes, nothing, or the deadline's
/// refusal and its row.
pub fn answer(outcome: &Outcome, refusal: Option<&Refusal>, log: &LogFile) {
    match outcome {
        Outcome::Answered(bytes) => emit(bytes),
        Outcome::Failed(status) => {
            let said = status.map_or_else(
                || "could not be waited on".to_owned(),
                |s| format!("ended with {s}"),
            );
            let _ = writeln!(
                std::io::stderr(),
                "{} hook: the Python engine {said}. No opinion given.",
                crate::NAME
            );
        }
        Outcome::Deadline => {
            if let Some(refusal) = refusal {
                emit(&refusal.bytes);
                log.record(&refusal.row);
            }
        }
    }
}

/// `"engine": "python"`: run the engine at `engine` and give its answer.
///
/// # Errors
///
/// The child could not be started, so the caller lets the Rust engine decide.
pub fn run(
    request: Request,
    stdin: &[u8],
    env: &crate::hook::env::Env,
    engine: &Path,
    at: Instant,
) -> std::io::Result<()> {
    let refusal = super::super::deadline_refusal(request, stdin, env);
    let running = spawn(engine, request.registered_ms, stdin)?;
    let outcome = running.wait_until(at);
    answer(&outcome, refusal.as_ref(), &LogFile::at(env.log_path()));
    Ok(())
}
