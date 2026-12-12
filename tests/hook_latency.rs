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

#[test]
fn a_call_no_check_fires_on_costs_at_most_two_ms_over_version() {
    let sandbox = Sandbox::new("latency");
    let bash = payload(
        "PreToolUse",
        "Bash",
        json!({"command": "git status --short"}),
        "/",
    );
    let hook_args = ["hook", "pre-tool-use", "--agent", "claude-code"];

    let mut version = Vec::with_capacity(ROUNDS);
    let mut hook = Vec::with_capacity(ROUNDS);
    for round in 0..=ROUNDS {
        let start = Instant::now();
        let v = feed(sandbox.command(BIN, &["--version"]), b"");
        let v_took = start.elapsed();
        let start = Instant::now();
        let h = feed(sandbox.command(BIN, &hook_args), &bash);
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
    let over = hook.saturating_sub(version);
    eprintln!("keyless --version {version:?}, keyless hook {hook:?}, over {over:?}");
    assert!(
        over <= BUDGET,
        "keyless hook took {hook:?} at the median against {version:?} for --version: \
         {over:?} over, past the {BUDGET:?} budget"
    );
}
