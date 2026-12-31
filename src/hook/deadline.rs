//! Refuse a call the engine cannot judge before the agent stops waiting for it.
//!
//! Claude Code kills a hook that outlives the entry's `timeout` and lets the
//! tool call through, so a command slow enough to judge would otherwise be a
//! command nobody judged. The engine watches its own wall clock and, short of
//! that limit, answers with a refusal that says the call took too long to
//! judge. This is the Python engine's `keyless_hooks/deadline.py`, with the same
//! limit, message and row.
//!
//! # Which limit applies
//!
//! The registered command carries it: `--registered-timeout <seconds>`, written
//! by setup into the same entry as the `timeout` it mirrors. An entry without
//! the flag was written before the flag existed, and every one of those
//! registered 10 seconds, so 10 is the default. Nothing is read at run time.
//!
//! # Why the wall clock
//!
//! The agent's timeout counts wall time, so on a starved host a call that needs
//! one second of CPU can pass thirty of wall. The deadline is four fifths of
//! the registered limit, measured from the first statement of `keyless hook`.
//!
//! # How it fires
//!
//! A watchdog thread sleeps until the deadline. The refusal's bytes and row are
//! built before any check runs, so at the deadline it writes them and exits the
//! process with 0. One flag decides which of the two writers answers, so the
//! agent never reads two objects. A panic outside a check still aborts the
//! process, watchdog and all, so a crash fails open.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::adapter::Adapter;
use super::call::Call;
use super::config::Config;
use super::decisions::{LogFile, Mode, Row, Sink};
use super::event::Event;
use super::pyos::Raised;
use super::registry::{Check, Tier};
use super::verdict::{Opinion, Verdict};

/// The decision row's check id.
pub const CHECK: &str = "KL-DEADLINE";

/// The argument that carries the registered limit.
pub const FLAG: &str = "--registered-timeout";

/// Every entry written before [`FLAG`] existed registered this limit.
pub const DEFAULT_REGISTERED_MS: u64 = 10_000;

/// The limit `keyless setup` registers, as `timeout` and as [`FLAG`]: the
/// entries in `hooks/settings-fragment.json`, which a test holds to this.
pub const SETUP_REGISTERED_MS: u64 = 60_000;

/// What the agent is told, byte for byte the Python engine's `MESSAGE`.
pub const MESSAGE: &str = "Too long to judge: keyless could not finish checking this call before \
     Claude Code stops waiting for its guard, so it refuses the call rather \
     than let it run unchecked. Split the work into smaller calls: a long \
     command into several shorter ones, a large write into several edits.";

/// The longest limit read from the flag: one day. A larger value is a mistake,
/// not a registration.
pub const MAX_REGISTERED_MS: u64 = 86_400_000;

/// The registered limit in milliseconds, from the flag's value.
///
/// Anything that is not a decimal number of seconds from one millisecond to
/// [`MAX_REGISTERED_MS`] leaves the default standing, because a wrong value must
/// never lift the deadline.
#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
pub fn registered_ms(value: Option<&str>) -> u64 {
    let Some(value) = value else {
        return DEFAULT_REGISTERED_MS;
    };
    let (whole, fraction) = value.split_once('.').unwrap_or((value, "0"));
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !digits(fraction) {
        return DEFAULT_REGISTERED_MS;
    }
    let Ok(seconds) = value.parse::<f64>() else {
        return DEFAULT_REGISTERED_MS;
    };
    let ms = (seconds * 1000.0).floor();
    // A day in milliseconds is exact in an f64, so the casts below lose
    // nothing: `ms` is in range by this test and whole by `floor`.
    if !(1.0..=MAX_REGISTERED_MS as f64).contains(&ms) {
        return DEFAULT_REGISTERED_MS;
    }
    ms as u64
}

/// Four fifths of the registered limit.
#[must_use]
pub const fn deadline_ms(registered: u64) -> u64 {
    registered.saturating_mul(4) / 5
}

/// What the watchdog writes at the deadline: the bytes for stdout and the row.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub bytes: Vec<u8>,
    pub row: Row,
}

/// The refusal for `call`, rendered by its agent's adapter.
#[must_use]
pub fn refusal(
    adapter: &dyn Adapter,
    call: &Call,
    observe: bool,
    limit_ms: u64,
) -> Option<Refusal> {
    let (verdict, mode) = if observe {
        (
            Verdict::Proceed {
                updated: Map::new(),
                context: vec![format!(
                    "[observe] {CHECK} would block this call.\n\n{MESSAGE}"
                )],
            },
            Mode::Observe,
        )
    } else {
        (
            Verdict::Deny {
                reason: MESSAGE.to_owned(),
            },
            Mode::Enforce,
        )
    };
    let mut detail = Map::new();
    detail.insert("deadline_ms".to_owned(), Value::from(limit_ms));
    Some(Refusal {
        bytes: adapter.render(call, &verdict)?,
        row: Row::about(CHECK, "deny", mode, call, Some(detail)),
    })
}

/// Which writer answers: the engine or the watchdog. Whoever claims it first.
#[derive(Debug, Clone, Default)]
pub struct Gate(Arc<AtomicBool>);

impl Gate {
    /// `true` for the first caller only.
    #[must_use]
    pub fn claim(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }
}

/// Start the watchdog: at `at`, unless `gate` was claimed first, write
/// `refusal`, append its row to `log` and exit 0.
///
/// A thread that cannot be started leaves the call with no deadline, which is
/// where it stood before the deadline existed.
pub fn arm(gate: &Gate, at: Instant, refusal: Refusal, log: LogFile) {
    let gate = gate.clone();
    let _ = std::thread::Builder::new()
        .name("keyless-hook-deadline".to_owned())
        .spawn(move || {
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            if !gate.claim() {
                return;
            }
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&refusal.bytes);
            let _ = out.flush();
            drop(out);
            log.record(&refusal.row);
            std::process::exit(0);
        });
}

/// When the deadline falls for a call that started at `started`.
#[must_use]
pub fn at(started: Instant, registered: u64) -> Instant {
    started + Duration::from_millis(deadline_ms(registered))
}

/// The id of the test-only check that sleeps. See [`with_test_slow_check`].
pub const SLOW_CHECK: &str = "KL-TEST-SLOW";

/// The variable that registers [`SLOW_CHECK`], in milliseconds.
pub const SLOW_CHECK_ENV: &str = "KEYLESS_HOOK_TEST_SLOW_CHECK";

/// `checks`, with a check that sleeps for `KEYLESS_HOOK_TEST_SLOW_CHECK`
/// milliseconds ahead of every other, in a debug build where that variable is
/// set. It is how the tests make a call slow without a slow input. A release
/// build reads no such variable and has no such row.
#[must_use]
pub fn with_test_slow_check(checks: Vec<Check>) -> Vec<Check> {
    if slow_check_ms().is_none() {
        return checks;
    }
    let mut out = Vec::with_capacity(checks.len() + 2);
    for event in [Event::PreToolUse, Event::PostToolUse] {
        out.push(Check {
            id: SLOW_CHECK,
            event,
            tier: Tier::Block,
            run: sleeps,
        });
    }
    out.extend(checks);
    out
}

fn slow_check_ms() -> Option<u64> {
    #[cfg(debug_assertions)]
    {
        std::env::var(SLOW_CHECK_ENV).ok()?.parse().ok()
    }
    #[cfg(not(debug_assertions))]
    {
        None
    }
}

#[allow(clippy::unnecessary_wraps)]
fn sleeps(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    if let Some(ms) = slow_check_ms() {
        std::thread::sleep(Duration::from_millis(ms));
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
#[path = "deadline_tests.rs"]
mod tests;
