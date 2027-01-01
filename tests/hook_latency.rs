//! The engine's cost on a call no check fires on: at most 2 ms of CPU at the
//! median over the binary's own `keyless --version`.
//!
//! A hook sits in front of every tool call, so its cost decides whether it
//! stays installed. The budget is a DELTA over the same binary's cheapest run,
//! measured interleaved in one loop, so a ratio never reports the host's
//! process start as the engine's cost.
//! `docs/adr/0006-the-binary-is-the-only-artifact.md` states the budget.
//!
//! Both terms are CPU time, user plus system, as the kernel charges each
//! process and `wait4` reports it, never wall time. On a host shared by about
//! twenty-five agent sessions, at a load average of 200 to 300, a
//! process spends most of its wall time waiting for a processor, and that wait
//! grows with how long the process lives and with nothing the engine does.
//! Measured interleaved, 41 rounds per run, at load averages 210 to 490 under
//! a CPU burn and a fork storm: the wall-clock median delta read the unchanged
//! hook as over budget in 5 runs of 10 and missed a planted 3 ms of CPU in 4.
//! The CPU median delta of the unchanged hook stayed within -0.40 to +0.40 ms
//! across 54 runs, quiet and loaded, at normal priority and at the utility QoS
//! the machine's job queue runs under, and read the planted 3 ms as +2.67 ms
//! or more in every one of 54 runs.
//!
//! debt: CPU time does not see a hook that WAITS — a sleep, a lock, a socket —
//!       so a no-fire call that starts blocking passes this test. No load-proof
//!       reading of off-CPU time was found: the minimum of wall minus CPU read
//!       the unchanged hook as over budget in 1 run of 10 at load, and macOS's
//!       `ri_runnable_time` does not account a process's whole run: a 3 ms spin
//!       before `main` left it below CPU time. Upgrade trigger: the no-fire
//!       path gains a wait, or a reading that separates blocked time from
//!       runnable time. #179
//!
//! debt: the budget is asserted only on the calls the engine meets today: a
//!       short `Bash` command and a small `Write`. In release a single `for`
//!       loop costs +1.58 ms of CPU, +2.26 ms with a pipe after it, and a 1 KB
//!       `&&` chain +3.17 ms; in debug that piped loop costs +5.46 ms. So a
//!       realistic command is over budget in the shipped binary and further
//!       over in the debug build this test runs.
//!       Both are measured and printed on every run below, not asserted.
//!       Upgrade trigger: the engine holds the budget on them in release, and
//!       this test measures a release build. #185
//!
//! A 100 KB `Write` that KL-WRITE scans for literals has a budget of its own:
//! at most 20 ms of CPU over `--version` at the median.

mod hook_support;

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hook_support::{BIN, Sandbox, payload};
use serde_json::json;

const ROUNDS: usize = 41;
const BUDGET: Duration = Duration::from_millis(2);
const SCAN_BUDGET: Duration = Duration::from_millis(20);

/// One run: its wall time, the CPU the kernel charged it, and its stdout.
struct Run {
    wall: Duration,
    cpu: Duration,
    stdout: Vec<u8>,
    success: bool,
}

/// Run `command` with `stdin`, reaping it with `wait4` for its own rusage.
fn charged(mut command: Command, stdin: &[u8]) -> Run {
    let start = Instant::now();
    #[allow(
        clippy::zombie_processes,
        reason = "reaped below by wait4, for its rusage"
    )]
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("cannot start keyless");
    // A child that exits without reading closes the pipe; that is its answer.
    let _ = child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(stdin);
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .expect("stdout was piped")
        .read_to_end(&mut stdout)
        .expect("cannot read keyless's stdout");
    let pid = nix::libc::pid_t::try_from(child.id()).expect("a pid fits a pid_t");
    let mut status = 0;
    // SAFETY: an all-zero rusage is valid; wait4 fills it.
    let mut usage: nix::libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: pid is this process's own unreaped child, and both out-pointers
    // are live. `child` is never waited on through std afterwards.
    let reaped = unsafe { nix::libc::wait4(pid, &raw mut status, 0, &raw mut usage) };
    assert_eq!(reaped, pid, "wait4 did not reap keyless");
    let wall = start.elapsed();
    let tv = |t: nix::libc::timeval| {
        Duration::from_secs(u64::try_from(t.tv_sec).expect("non-negative"))
            + Duration::from_micros(u64::try_from(t.tv_usec).expect("non-negative"))
    };
    Run {
        wall,
        cpu: tv(usage.ru_utime) + tv(usage.ru_stime),
        stdout,
        success: nix::libc::WIFEXITED(status) && nix::libc::WEXITSTATUS(status) == 0,
    }
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

/// The median CPU of `keyless hook` on `stdin` over `keyless --version`,
/// interleaved, with the call required to be one no check fires on.
fn over_version(sandbox: &Sandbox, tool: &str, stdin: &[u8]) -> Duration {
    let hook_args = ["hook", "pre-tool-use", "--agent", "claude-code"];
    let (mut version, mut hook) = (Vec::new(), Vec::new());
    for round in 0..=ROUNDS {
        let v = charged(sandbox.command(BIN, &["--version"]), b"");
        let h = charged(sandbox.command(BIN, &hook_args), stdin);
        assert!(v.success && h.success);
        assert!(
            h.stdout.is_empty(),
            "{tool}: the call must be one no check fires on"
        );
        // The first round pays the page cache for both; it is not a sample.
        if round > 0 {
            version.push(v);
            hook.push(h);
        }
    }
    let cpu = |runs: &[Run]| median(runs.iter().map(|r| r.cpu).collect());
    let wall = |runs: &[Run]| median(runs.iter().map(|r| r.wall).collect());
    let (v_cpu, h_cpu) = (cpu(&version), cpu(&hook));
    let over = h_cpu.saturating_sub(v_cpu);
    eprintln!(
        "{tool}: CPU keyless --version {v_cpu:?}, keyless hook {h_cpu:?}, over {over:?}; \
         wall, not asserted: {:?} and {:?}",
        wall(&version),
        wall(&hook)
    );
    over
}

fn bash(command: &str) -> Vec<u8> {
    payload("PreToolUse", "Bash", json!({"command": command}), "/")
}

/// A `Bash` call runs KL-FILE's scan of every statement in five views; a
/// `Write` runs KL-DEST's classification of its destination. Neither fires
/// here, and both are what every session pays on nearly every call.
#[test]
fn a_call_no_check_fires_on_costs_at_most_two_ms_of_cpu_over_version() {
    let sandbox = Sandbox::new("latency");
    let write = payload(
        "PreToolUse",
        "Write",
        json!({"file_path": "/tmp/keyless-latency-probe/src/main.rs", "content": "fn main() {}\n"}),
        "/",
    );
    for (tool, stdin) in [("Bash", bash("git status --short")), ("Write", write)] {
        let over = over_version(&sandbox, tool, &stdin);
        assert!(
            over <= BUDGET,
            "{tool}: keyless hook spent {over:?} of CPU over --version at the median, past \
             the {BUDGET:?} budget"
        );
    }
    // Measured, not asserted: the realistic shapes the engine does not yet
    // hold the budget on (#185). Printed so the gap is read on every run.
    for (shape, stdin) in [
        (
            "Bash loop, not asserted (#185)",
            bash("for f in src/*.rs; do wc -l \"$f\"; done"),
        ),
        (
            "Bash find -exec, not asserted",
            bash("find src -name '*.rs' -exec wc -l {} \\; -exec grep -l fn {} +"),
        ),
        (
            "Bash shell string of quoted pieces after a cd, not asserted",
            bash("cd src && bash -c 'git '\"status --short\" && sh -c \"l\"'s -la'"),
        ),
        (
            "Bash 1 KB chain, not asserted (#185)",
            bash(
                &["mkdir -p out/a && cp src/main.rs out/a/ && ls -la out/a | wc -l"; 15]
                    .join(" && "),
            ),
        ),
    ] {
        over_version(&sandbox, shape, &stdin);
    }
    // Measured, not asserted: the KL-SWITCH, KL-CONFIG and KL-CLOBBER scans run
    // in full on these, which name what each looks for and fire on none.
    for (shape, stdin) in [
        (
            "Bash reading a settings file, not asserted",
            bash("cat ~/.claude/settings.json"),
        ),
        (
            "Bash reading the guard config, not asserted",
            bash("jq . ~/.config/keyless/hooks.json"),
        ),
        (
            "Bash removing a build log, not asserted",
            bash("rm -f build.log && ln -s a b"),
        ),
        (
            "Bash keyless run, not asserted",
            bash("keyless run -s NAME -- printenv HOME"),
        ),
        (
            "Bash python reader, not asserted",
            bash("python3 -c 'import json; print(json.load(open(\"x.json\")))'"),
        ),
    ] {
        over_version(&sandbox, shape, &stdin);
    }
}

/// A 100 KB `Write` is scanned whole by KL-WRITE's fingerprint: every vendor
/// prefix, every positional rule and every credential keyword. The text is
/// ordinary source that names credentials and holds none, so every rule runs
/// and none fires.
#[test]
fn a_100_kb_write_scan_costs_at_most_twenty_ms_of_cpu_over_version() {
    let sandbox = Sandbox::new("latency-scan");
    let line = "    let token_count = parse(config.secret, \"short\"); // Authorization: see docs --token\n";
    let content: String = line.repeat(100 * 1024 / line.len() + 1);
    assert!(content.len() >= 100 * 1024);
    let write = payload(
        "PreToolUse",
        "Write",
        json!({"file_path": "/tmp/keyless-latency-probe/src/scan.rs", "content": content}),
        "/",
    );
    let over = over_version(&sandbox, "Write 100 KB scan", &write);
    assert!(
        over <= SCAN_BUDGET,
        "Write 100 KB scan: keyless hook spent {over:?} of CPU over --version at the median, \
         past the {SCAN_BUDGET:?} budget"
    );
}
