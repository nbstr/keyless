//! What `keyless hook` costs per command shape and size, in CPU over the
//! binary's own `keyless --version`: the baseline for #185, and the reading
//! that says whether a change to the engine moved it.
//!
//! Run it by hand, never in the gate: it times a release build (the bench
//! profile inherits `release`), and its largest cells take seconds each.
//!
//! ```text
//! cq run -- cargo bench --bench hook_perf
//! ```
//!
//! Both terms are user plus system CPU as `wait4` reports it, measured
//! interleaved, by the method `tests/hook_latency.rs` sets out: on a host at a
//! load average of 200 a process spends most of its wall time waiting for a
//! processor, and CPU is the reading that does not move with that wait. It
//! inherits that method's blind spot, too (#179): a call that WAITS costs no
//! CPU and is not seen here.
//!
//! Every payload is one no check fires on, the path ADR 0006 budgets at 2 ms,
//! and the run fails if any cell fires: a shape that fires times a refusal,
//! not the no-fire path.
//!
//! Knobs, all optional:
//!
//! - `KEYLESS_PERF_BIN`: the binary to time, default the one this bench was
//!   built with. Point it at a prototype's build to compare two engines.
//! - `KEYLESS_PERF_SHAPES`: comma-separated shape names, default all.
//! - `KEYLESS_PERF_SIZES`: comma-separated byte sizes, default
//!   `100,1024,8192,65536,262144`.
//! - `KEYLESS_PERF_ROUNDS`: rounds per cell, default 9. A cell whose first
//!   call costs over a second runs 3, so the largest sizes stay affordable.
//! - `KEYLESS_PERF_CAP_MS`: a cell whose median is over this many ms of CPU
//!   ends its shape (the larger sizes are reported as skipped), default 8000,
//!   under Claude Code's 10-second hook timeout.
//! - `KEYLESS_PERF_TIMEOUT`: seconds, passed to `keyless hook` as
//!   `--registered-timeout`. The engine refuses a call it has not judged by
//!   four fifths of that limit, measured in WALL time, so on a loaded host a
//!   large cell is refused rather than timed; a large value (`7200`) times the
//!   engine whatever the load. Unset, the engine's own default applies.
//! - `KEYLESS_PERF_OUT`: a path to write the table to as tab-separated values,
//!   one line appended per cell as it is measured, so a run the queue ends
//!   early keeps every cell it finished.

#[path = "../tests/hook_support/mod.rs"]
mod hook_support;

#[path = "hook_perf/cpu.rs"]
mod cpu;
#[path = "hook_perf/shapes.rs"]
mod shapes;

use std::fmt::Write as _;
use std::io::Write as _;
use std::time::Duration;

use cpu::{Cell, measure};
use hook_support::{BIN, Sandbox, payload};
use serde_json::json;
use shapes::SHAPES;

const DEFAULT_SIZES: &[usize] = &[100, 1024, 8192, 65_536, 262_144];

/// The optional tab-separated copy of the table, appended to per cell.
struct Out(Option<std::fs::File>);

impl Out {
    fn open() -> Self {
        Out(std::env::var("KEYLESS_PERF_OUT").ok().map(|path| {
            let mut file = std::fs::File::create(&path).expect("cannot create KEYLESS_PERF_OUT");
            writeln!(file, "shape\ttarget_bytes\tbytes\trounds\tover_ms\tk")
                .expect("cannot write KEYLESS_PERF_OUT");
            file
        }))
    }

    fn line(&mut self, line: &str) {
        if let Some(file) = &mut self.0 {
            writeln!(file, "{line}").expect("cannot write KEYLESS_PERF_OUT");
        }
    }
}

fn env_list(name: &str) -> Option<Vec<String>> {
    std::env::var(name).ok().map(|v| {
        v.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    })
}

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The growth exponent between two cells: `k` in `cost ∝ size^k`.
fn exponent(a: &Cell, b: &Cell) -> Option<f64> {
    let (ta, tb) = (a.over.as_secs_f64(), b.over.as_secs_f64());
    #[allow(clippy::cast_precision_loss, reason = "sizes are far below 2^52")]
    let (sa, sb) = (a.bytes as f64, b.bytes as f64);
    (ta > 0.0 && tb > 0.0 && sb > sa).then(|| (tb / ta).ln() / (sb / sa).ln())
}

fn main() {
    // `cargo bench` passes `--bench`; a filter word, if any, selects shapes.
    let filter: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let bin = std::env::var("KEYLESS_PERF_BIN").unwrap_or_else(|_| BIN.to_owned());
    let shapes = env_list("KEYLESS_PERF_SHAPES").unwrap_or(filter);
    let sizes: Vec<usize> = env_list("KEYLESS_PERF_SIZES").map_or_else(
        || DEFAULT_SIZES.to_vec(),
        |v| v.iter().filter_map(|s| s.parse().ok()).collect(),
    );
    let rounds = usize::try_from(env_number("KEYLESS_PERF_ROUNDS", 9)).unwrap_or(9);
    let cap = Duration::from_millis(env_number("KEYLESS_PERF_CAP_MS", 8000));
    let sandbox = Sandbox::new("perf");
    let timeout = std::env::var("KEYLESS_PERF_TIMEOUT").ok();
    let mut hook_args = vec!["hook", "pre-tool-use", "--agent", "claude-code"];
    if let Some(seconds) = timeout.as_deref() {
        hook_args.extend(["--registered-timeout", seconds]);
    }

    eprintln!("binary: {bin}");
    eprintln!("CPU over `keyless --version`, median; k = growth exponent from the previous size");
    let mut out = Out::open();
    let mut header = String::from("| shape |");
    for size in &sizes {
        let _ = write!(header, " {size} B |");
    }
    eprintln!("{header}");
    eprintln!("|---|{}", "---|".repeat(sizes.len()));

    for shape in SHAPES {
        if !shapes.is_empty() && !shapes.iter().any(|s| s == shape.label) {
            continue;
        }
        let mut row = format!("| {} |", shape.label);
        let mut previous: Option<Cell> = None;
        let mut capped = false;
        for &size in &sizes {
            if capped {
                row.push_str(" skipped |");
                out.line(&format!("{}\t{size}\t\t0\tskipped\t", shape.label));
                continue;
            }
            let command = (shape.build)(size);
            let stdin = payload("PreToolUse", "Bash", json!({"command": command}), "/");
            let label = format!("{} at {size} B", shape.label);
            let cell = measure(
                &sandbox,
                &bin,
                &hook_args,
                &stdin,
                command.len(),
                rounds,
                &label,
            );
            let k = previous.as_ref().and_then(|p| exponent(p, &cell));
            let ms = cell.over.as_secs_f64() * 1000.0;
            let shown_k = k.map_or_else(String::new, |k| format!(" (k={k:.2})"));
            let _ = write!(row, " {ms:.2} ms{shown_k} |");
            out.line(&format!(
                "{}\t{size}\t{}\t{}\t{ms:.3}\t{}",
                shape.label,
                cell.bytes,
                cell.rounds,
                k.map_or_else(String::new, |k| format!("{k:.3}"))
            ));
            capped = cell.over > cap;
            previous = Some(cell);
        }
        eprintln!("{row}");
    }
}
