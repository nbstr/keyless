//! The engine's cost on a call no check fires on: at most 2 ms at the median
//! over the binary's own `keyless --version`.
//!
//! A hook sits in front of every tool call, so its cost decides whether it
//! stays installed. The budget is a DELTA over the same binary's cheapest run,
//! measured interleaved in one loop, because machine load moves both terms
//! together; a ratio would report the host's process start as the engine's
//! cost. `docs/adr/0006-the-binary-is-the-only-artifact.md` states the budget.
//! The 100 KB `Write` scan's budget arrives with the check that scans.

mod hook_support;

use std::time::{Duration, Instant};

use hook_support::{BIN, Sandbox, feed, payload};
use serde_json::json;

const ROUNDS: usize = 41;
const BUDGET: Duration = Duration::from_millis(2);

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

/// The median cost of `keyless hook` on `stdin` over `keyless --version`,
/// interleaved, with the call required to be one no check fires on.
fn over_version(sandbox: &Sandbox, stdin: &[u8]) -> (Duration, Duration, Duration) {
    let hook_args = ["hook", "pre-tool-use", "--agent", "claude-code"];
    let mut version = Vec::with_capacity(ROUNDS);
    let mut hook = Vec::with_capacity(ROUNDS);
    for round in 0..=ROUNDS {
        let start = Instant::now();
        let v = feed(sandbox.command(BIN, &["--version"]), b"");
        let v_took = start.elapsed();
        let start = Instant::now();
        let h = feed(sandbox.command(BIN, &hook_args), stdin);
        let h_took = start.elapsed();
        assert!(v.status.success() && h.status.success());
        assert!(
            h.stdout.is_empty(),
            "the call must be one no check fires on"
        );
        // The first round pays the page cache for both; it is not a sample.
        if round > 0 {
            version.push(v_took);
            hook.push(h_took);
        }
    }
    let (version, hook) = (median(version), median(hook));
    (version, hook, hook.saturating_sub(version))
}

/// A `Bash` call runs KL-FILE's scan of every statement in five views; a
/// `Write` runs KL-DEST's classification of its destination. Neither fires
/// here, and both are what every session pays on nearly every call.
#[test]
fn a_call_no_check_fires_on_costs_at_most_two_ms_over_version() {
    let sandbox = Sandbox::new("latency");
    let calls = [
        (
            "Bash",
            payload(
                "PreToolUse",
                "Bash",
                json!({"command": "git status --short"}),
                "/",
            ),
        ),
        (
            "Write",
            payload(
                "PreToolUse",
                "Write",
                json!({"file_path": "/tmp/keyless-latency-probe/src/main.rs", "content": "fn main() {}\n"}),
                "/",
            ),
        ),
    ];
    for (tool, stdin) in &calls {
        let (version, hook, over) = over_version(&sandbox, stdin);
        eprintln!("{tool}: keyless --version {version:?}, keyless hook {hook:?}, over {over:?}");
        assert!(
            over <= BUDGET,
            "{tool}: keyless hook took {hook:?} at the median against {version:?} for \
             --version: {over:?} over, past the {BUDGET:?} budget"
        );
    }
}
