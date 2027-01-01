//! `"engine": "shadow"`: the Python engine answers, the Rust engine runs beside
//! it, and a disagreement is logged.
//!
//! The order is what keeps Python's answer Python's:
//!
//! 1. The Python engine is started. If it cannot be, the Rust engine decides,
//!    exactly as with no Python engine found, and nothing is compared.
//! 2. The Rust engine runs on a thread of this process while the interpreter
//!    starts, inside `crate::panics::isolate`, so a panic anywhere in it, even
//!    outside a check, is recorded as its failure and cannot abort the process
//!    that is about to give Python's answer. Its decision rows go to a capture,
//!    not the decision log, which holds the Python engine's rows alone. Its
//!    names-only views are collected, not written, so the file the agent is
//!    pointed at is the Python engine's.
//! 3. Python's answer is written the moment it is known: its stdout when it
//!    exited 0, nothing when it failed, the deadline's refusal and row when it
//!    was still running at the deadline and was killed.
//! 4. The Rust engine is given until the same deadline. One that has not
//!    answered by then is taken as answering with the deadline's refusal,
//!    which is what it would have done alone.
//! 5. The two are compared ([`super::compare`]), the counters are updated and a
//!    disagreement is appended ([`super::shadowlog`]), and only then does the
//!    process exit.

use std::path::Path;
use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use super::super::Request;
use super::super::checks::file_read::view;
use super::super::deadline;
use super::super::decisions::{LogFile, Row, Sink};
use super::super::env::Env;
use super::super::registry;
use super::compare::{Exit, Side, facets};
use super::python::{self, Outcome};
use super::row::{About, row};
use super::shadowlog::ShadowLog;

/// The decision rows the Rust engine would have written.
#[derive(Default)]
struct Captured(Mutex<Vec<Row>>);

impl Sink for Captured {
    fn record(&self, row: &Row) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(row.clone());
    }
}

/// What the Rust engine's shadow run produced.
struct RustRun {
    stdout: Option<Vec<u8>>,
    views: Vec<(String, Vec<u8>)>,
}

fn elapsed_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Whether any view the Rust engine would have written differs from the file
/// the Python engine left at the same path.
#[must_use]
pub fn views_differ(views: &[(String, Vec<u8>)]) -> bool {
    views
        .iter()
        .any(|(path, bytes)| std::fs::read(path).ok().as_deref() != Some(bytes.as_slice()))
}

/// Run shadow mode for one call.
///
/// # Errors
///
/// The Python engine could not be started, so the caller lets the Rust engine
/// decide alone.
pub fn run(
    request: Request,
    stdin: &[u8],
    env: &Env,
    engine: &Path,
    at: Instant,
) -> std::io::Result<()> {
    let started = Instant::now();
    let refusal = super::super::deadline_refusal(request, stdin, env);
    let running = python::spawn(engine, request.registered_ms, stdin)?;

    let (send, done) = mpsc::channel();
    let (rust_stdin, rust_env) = (stdin.to_vec(), env.clone());
    let spawned = std::thread::Builder::new()
        .name("keyless-hook-shadow-rust".to_owned())
        .spawn(move || {
            let checks = deadline::with_test_slow_check(registry::for_process());
            let outcome = crate::panics::isolate(|| {
                view::capturing(|| {
                    super::super::respond_to(
                        request,
                        &rust_stdin,
                        &rust_env,
                        &checks,
                        &Captured::default(),
                    )
                })
            });
            let _ = send.send((
                outcome.map(|(stdout, views)| RustRun { stdout, views }),
                elapsed_ms(started),
            ));
        });

    let outcome = running.wait_until(at);
    let python_ms = elapsed_ms(started);
    let log = LogFile::at(env.log_path());
    python::answer(&outcome, refusal.as_ref(), &log);

    let refused = refusal
        .as_ref()
        .map(|r| r.bytes.clone())
        .unwrap_or_default();
    let python_side = match &outcome {
        Outcome::Answered(bytes) => Side {
            exit: Exit::Ok,
            stdout: bytes.clone(),
            elapsed_ms: python_ms,
        },
        Outcome::Failed(_) => Side {
            exit: Exit::Failed,
            stdout: Vec::new(),
            elapsed_ms: python_ms,
        },
        Outcome::Deadline => Side {
            exit: Exit::Deadline,
            stdout: refused.clone(),
            elapsed_ms: python_ms,
        },
    };

    let waited = if spawned.is_ok() {
        done.recv_timeout(at.saturating_duration_since(Instant::now()))
            .ok()
    } else {
        None
    };
    let (rust_side, views) = match waited {
        Some((Ok(run), ms)) => (
            Side {
                exit: Exit::Ok,
                stdout: run.stdout.unwrap_or_default(),
                elapsed_ms: ms,
            },
            run.views,
        ),
        Some((Err(_), ms)) => (
            Side {
                exit: Exit::Failed,
                stdout: Vec::new(),
                elapsed_ms: ms,
            },
            Vec::new(),
        ),
        None => (
            Side {
                exit: Exit::Deadline,
                stdout: refused,
                elapsed_ms: elapsed_ms(started),
            },
            Vec::new(),
        ),
    };

    // Python's view is on disk only when Python answered.
    let views_differ = matches!(outcome, Outcome::Answered(_)) && views_differ(&views);
    let differ = facets(&python_side, &rust_side, views_differ);
    let event = request.event.name();
    let line = (!differ.is_empty()).then(|| {
        row(
            &About::of(event, stdin),
            stdin,
            &python_side,
            &rust_side,
            &differ,
        )
    });
    ShadowLog::for_process(env.paths.hooks_state.path.clone()).record(event, line.as_deref());
    Ok(())
}
